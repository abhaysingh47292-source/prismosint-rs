import { createHash } from "node:crypto";

const SOURCE_TIMEOUT_MS = 4500;
const MIN_QUERY_LEN = 2;
const MAX_QUERY_LEN = 120;
const MAX_EMAIL_LEN = 254;
const USER_AGENT = "PrismOSINT-PublicLookup/1.0 (+https://vercel.com)";

const LIMITATIONS = [
  "Vercel serverless functions cannot run local CLI binaries (maigret, sherlock, user-scanner, phonsint).",
  "Only public, free, keyless APIs are queried — private, authenticated, or paywalled accounts are never accessed.",
  "Phone numbers cannot be mapped to hidden usernames or private account identities.",
  "Gravatar checks generate a local SHA-256 hash link passively; raw email addresses are never sent externally, logged, or echoed back."
];

const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]{2,}$/;
const HANDLE_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/;
const OPENLIBRARY_KEY_RE = /^OL\d+A$/;

const HTML_ENTITIES = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#39;": "'",
  "&#039;": "'",
  "&nbsp;": " "
};

function setApiHeaders(res) {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function sendJson(res, statusCode, payload) {
  setApiHeaders(res);
  res.statusCode = statusCode;
  res.end(JSON.stringify(payload));
}

function parseQueryParams(req) {
  if (req.query && typeof req.query === "object") {
    const q = Array.isArray(req.query.q) ? req.query.q[0] : req.query.q;
    const email = Array.isArray(req.query.email) ? req.query.email[0] : req.query.email;
    return {
      q: typeof q === "string" ? q : "",
      email: typeof email === "string" ? email : ""
    };
  }
  const url = new URL(req.url || "/api/lookup", "http://localhost");
  return {
    q: url.searchParams.get("q") || "",
    email: url.searchParams.get("email") || ""
  };
}

function validateQuery(raw) {
  const cleaned = String(raw || "").replace(/\s+/g, " ").trim();
  if (!cleaned) {
    return { ok: false, message: "Query parameter 'q' is required." };
  }
  if (cleaned.length < MIN_QUERY_LEN || cleaned.length > MAX_QUERY_LEN) {
    return {
      ok: false,
      message: `Query length must be between ${MIN_QUERY_LEN} and ${MAX_QUERY_LEN} characters.`
    };
  }
  if (CONTROL_CHAR_RE.test(cleaned) || /[<>]/.test(cleaned)) {
    return { ok: false, message: "Query contains disallowed control or markup characters." };
  }
  if (!/[a-zA-Z0-9\p{L}\p{N}]/u.test(cleaned)) {
    return { ok: false, message: "Query must contain at least one letter or digit." };
  }
  return { ok: true, value: cleaned };
}

function validateEmail(raw) {
  const cleaned = String(raw || "").trim().toLowerCase();
  if (!cleaned) return { ok: true, value: "" };
  if (cleaned.length > MAX_EMAIL_LEN || CONTROL_CHAR_RE.test(cleaned) || !EMAIL_RE.test(cleaned)) {
    return { ok: false, message: "Optional 'email' parameter is not a valid email address." };
  }
  return { ok: true, value: cleaned };
}

function sanitizeUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return "";
    }
    return parsed.href;
  } catch {
    return "";
  }
}

function cleanText(raw, maxLen = 260) {
  if (raw === null || raw === undefined) return "";
  const stripped = String(raw)
    .replace(/<[^>]*>/g, " ")
    .replace(/&(?:amp|lt|gt|quot|#39|#039|nbsp);/g, (m) => HTML_ENTITIES[m] || " ")
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (stripped.length <= maxLen) return stripped;
  return `${stripped.slice(0, maxLen - 1).trimEnd()}…`;
}

function tokenize(str) {
  return String(str || "")
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((t) => t.length >= 2);
}

function computeScore(query, primaryText, secondaryText = "", bonus = 0) {
  const qNorm = query.toLowerCase().trim();
  const pNorm = String(primaryText || "").toLowerCase().trim();
  const combined = `${pNorm} ${String(secondaryText || "").toLowerCase()}`.trim();

  if (!combined) return 0.1;

  let score = 0.2;
  if (pNorm === qNorm) {
    score = 0.92;
  } else if (pNorm.startsWith(qNorm) && qNorm.length >= 3) {
    score = 0.78;
  } else if (pNorm.includes(qNorm) && qNorm.length >= 3) {
    score = 0.68;
  } else if (combined.includes(qNorm) && qNorm.length >= 3) {
    score = 0.56;
  } else {
    const qTokens = [...new Set(tokenize(qNorm))];
    if (qTokens.length > 0) {
      const cTokens = new Set(tokenize(combined));
      let hits = 0;
      for (const t of qTokens) {
        if (cTokens.has(t) || combined.includes(t)) hits += 1;
      }
      score = 0.2 + 0.5 * (hits / qTokens.length);
    }
  }

  return Math.round(Math.min(1, Math.max(0, score + bonus)) * 100) / 100;
}

function isTimeoutError(err) {
  return (
    err?.name === "TimeoutError" ||
    err?.name === "AbortError" ||
    err?.code === "ABORT_ERR"
  );
}

async function fetchJson(url, timeoutMs = SOURCE_TIMEOUT_MS) {
  const safe = sanitizeUrl(url);
  if (!safe) {
    throw new Error("Blocked invalid upstream URL");
  }
  const response = await fetch(safe, {
    method: "GET",
    headers: {
      "User-Agent": USER_AGENT,
      Accept: "application/json"
    },
    signal: AbortSignal.timeout(timeoutMs)
  });

  if (!response.ok) {
    const hint = response.status === 429 ? " (rate limited)" : "";
    throw new Error(`HTTP ${response.status}${hint}`);
  }
  return response.json();
}

async function runSource(meta, executor) {
  const started = Date.now();
  try {
    const { items = [], note = "" } = await executor();
    const cleanedItems = items
      .filter((item) => item && sanitizeUrl(item.url))
      .map((item, idx) => ({
        id: `${meta.id}:${idx + 1}`,
        source: meta.id,
        source_label: meta.label,
        category: meta.category,
        title: cleanText(item.title, 140) || meta.label,
        handle: cleanText(item.handle || "", 80),
        url: sanitizeUrl(item.url),
        snippet: cleanText(item.snippet || "", 260),
        meta: cleanText(item.meta || "", 140),
        score: Math.round(Math.min(1, Math.max(0, Number(item.score) || 0)) * 100) / 100,
        passive: Boolean(item.passive)
      }));

    return {
      source: {
        id: meta.id,
        label: meta.label,
        category: meta.category,
        status: "ok",
        count: cleanedItems.length,
        duration_ms: Date.now() - started,
        note: cleanText(note, 180)
      },
      items: cleanedItems
    };
  } catch (err) {
    const timedOut = isTimeoutError(err);
    return {
      source: {
        id: meta.id,
        label: meta.label,
        category: meta.category,
        status: timedOut ? "timeout" : "error",
        count: 0,
        duration_ms: Date.now() - started,
        note: timedOut
          ? `Timed out after ${SOURCE_TIMEOUT_MS}ms`
          : cleanText(err?.message || "Request failed", 140)
      },
      items: []
    };
  }
}

async function lookupGitHub(query) {
  const url = `https://api.github.com/search/users?q=${encodeURIComponent(query)}&per_page=6`;
  const data = await fetchJson(url);
  const rawItems = Array.isArray(data?.items) ? data.items : [];
  const items = rawItems.slice(0, 6).map((u) => {
    const login = cleanText(u.login, 80);
    const kind = cleanText(u.type || "User", 30);
    return {
      title: login || "GitHub Account",
      handle: login ? `@${login}` : "",
      url: u.html_url,
      snippet: `Public GitHub ${kind.toLowerCase()} profile matched by username/name search.`,
      meta: kind,
      score: computeScore(query, login, `${login} ${kind}`, u.type === "User" ? 0.04 : 0)
    };
  });
  const total = Number.isFinite(data?.total_count) ? data.total_count : items.length;
  return {
    items,
    note: total > items.length ? `Showing top ${items.length} of ${total} matches` : ""
  };
}

async function lookupWikipedia(query) {
  const url =
    `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(query)}` +
    "&srlimit=6&format=json&origin=*";
  const data = await fetchJson(url);
  const rawItems = Array.isArray(data?.query?.search) ? data.query.search : [];
  const items = rawItems
    .filter((entry) => Number.isInteger(entry?.pageid) && entry.pageid > 0)
    .slice(0, 6)
    .map((entry) => {
      const title = cleanText(entry.title, 140);
      const snippet = cleanText(entry.snippet, 240);
      return {
        title,
        url: `https://en.wikipedia.org/?curid=${entry.pageid}`,
        snippet: snippet || "Wikipedia article matching query.",
        meta: entry.wordcount ? `${entry.wordcount.toLocaleString("en-US")} words` : "Article",
        score: computeScore(query, title, snippet, 0)
      };
    });
  return { items };
}

async function lookupOpenAlex(query) {
  const url = `https://api.openalex.org/authors?search=${encodeURIComponent(query)}&per-page=6`;
  const data = await fetchJson(url);
  const rawItems = Array.isArray(data?.results) ? data.results : [];
  const items = rawItems.slice(0, 6).map((author) => {
    const name = cleanText(author.display_name, 120);
    const works = Number.isFinite(author.works_count) ? author.works_count : 0;
    const cited = Number.isFinite(author.cited_by_count) ? author.cited_by_count : 0;
    const institution = cleanText(
      author.last_known_institutions?.[0]?.display_name ||
        author.last_known_institution?.display_name ||
        "",
      100
    );
    const orcid = sanitizeUrl(author.orcid || "");
    const pageUrl = sanitizeUrl(author.id || "") || orcid;
    const parts = [];
    if (institution) parts.push(institution);
    parts.push(`${works.toLocaleString("en-US")} works`);
    if (cited > 0) parts.push(`${cited.toLocaleString("en-US")} citations`);
    return {
      title: name || "OpenAlex Author",
      handle: orcid ? orcid.replace("https://orcid.org/", "ORCID ") : "",
      url: pageUrl,
      snippet: parts.join(" · "),
      meta: orcid ? "ORCID linked" : "Scholarly author",
      score: computeScore(query, name, institution, works > 5 ? 0.04 : 0)
    };
  });
  return { items };
}

async function lookupCrossref(query) {
  const url = `https://api.crossref.org/works?query=${encodeURIComponent(query)}&rows=5`;
  const data = await fetchJson(url);
  const rawItems = Array.isArray(data?.message?.items) ? data.message.items : [];
  const items = rawItems.slice(0, 5).map((work) => {
    const title = cleanText(Array.isArray(work.title) ? work.title[0] : work.title, 160);
    const authors = Array.isArray(work.author)
      ? work.author
          .slice(0, 4)
          .map((a) => cleanText(`${a.given || ""} ${a.family || ""}`, 60))
          .filter(Boolean)
          .join(", ")
      : "";
    const venue = cleanText(
      Array.isArray(work["container-title"]) ? work["container-title"][0] : "",
      80
    );
    const year =
      work.published?.["date-parts"]?.[0]?.[0] ||
      work.created?.["date-parts"]?.[0]?.[0] ||
      "";
    const doi = typeof work.DOI === "string" ? work.DOI.trim() : "";
    const link = doi ? `https://doi.org/${encodeURIComponent(doi).replace(/%2F/gi, "/")}` : work.URL;
    const snippetParts = [];
    if (authors) snippetParts.push(authors);
    if (venue) snippetParts.push(venue);
    if (year) snippetParts.push(String(year));
    return {
      title: title || "Published Work",
      handle: doi ? `DOI ${cleanText(doi, 60)}` : "",
      url: link,
      snippet: snippetParts.join(" · ") || "Crossref bibliographic record.",
      meta: cleanText(work.type || "work", 32),
      score: computeScore(query, `${title} ${authors}`, venue, 0)
    };
  });
  return { items };
}

async function lookupStackExchange(query) {
  const url =
    "https://api.stackexchange.com/2.3/users?order=desc&sort=reputation" +
    `&inname=${encodeURIComponent(query)}&site=stackoverflow&pagesize=6`;
  const data = await fetchJson(url);
  const rawItems = Array.isArray(data?.items) ? data.items : [];
  const items = rawItems.slice(0, 6).map((user) => {
    const name = cleanText(user.display_name, 100);
    const rep = Number.isFinite(user.reputation) ? user.reputation : 0;
    const location = cleanText(user.location || "", 80);
    const parts = [`${rep.toLocaleString("en-US")} reputation`];
    if (location) parts.push(location);
    return {
      title: name || "Stack Overflow User",
      handle: user.user_id ? `user:${user.user_id}` : "",
      url: user.link,
      snippet: parts.join(" · "),
      meta: "Stack Overflow",
      score: computeScore(query, name, location, rep > 1000 ? 0.04 : 0)
    };
  });
  return {
    items,
    note: data?.quota_remaining !== undefined ? `API quota left: ${data.quota_remaining}` : ""
  };
}

async function lookupHackerNews(query) {
  const isHandle = HANDLE_RE.test(query);
  const requests = [];

  if (isHandle) {
    requests.push(
      fetchJson(
        `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(query)}` +
          `&tags=author_${encodeURIComponent(query)}&hitsPerPage=5`
      ).catch(() => ({ hits: [] }))
    );
  }
  requests.push(
    fetchJson(
      `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(query)}&hitsPerPage=5`
    )
  );

  const responses = await Promise.all(requests);
  const seen = new Set();
  const items = [];
  let authorHits = 0;

  responses.forEach((data, idx) => {
    const isAuthorSearch = isHandle && idx === 0;
    const hits = Array.isArray(data?.hits) ? data.hits : [];
    for (const hit of hits) {
      const objectId = cleanText(hit.objectID || "", 32);
      if (!objectId || seen.has(objectId)) continue;
      seen.add(objectId);
      if (isAuthorSearch) authorHits += 1;

      const title = cleanText(hit.title || hit.story_title || `Comment by ${hit.author || "user"}`, 150);
      const author = cleanText(hit.author || "", 60);
      const url = sanitizeUrl(hit.url) || `https://news.ycombinator.com/item?id=${encodeURIComponent(objectId)}`;
      const snippet = cleanText(
        hit.comment_text || (author ? `Posted by ${author} on Hacker News` : "Hacker News discussion"),
        220
      );
      items.push({
        title,
        handle: author ? `@${author}` : "",
        url,
        snippet,
        meta: isAuthorSearch ? "Author match" : Number.isFinite(hit.points) ? `${hit.points} pts` : "Story",
        score: computeScore(query, isAuthorSearch ? author : title, `${author} ${snippet}`, isAuthorSearch ? 0.08 : 0)
      });
      if (items.length >= 6) break;
    }
  });

  return {
    items,
    note: isHandle && authorHits > 0 ? `Matched ${authorHits} author item(s)` : ""
  };
}

async function lookupOpenLibrary(query) {
  const url = `https://openlibrary.org/search/authors.json?q=${encodeURIComponent(query)}&limit=6`;
  const data = await fetchJson(url);
  const rawItems = Array.isArray(data?.docs) ? data.docs : [];
  const items = rawItems.slice(0, 6).map((doc) => {
    const name = cleanText(doc.name, 120);
    const key = typeof doc.key === "string" ? doc.key.trim() : "";
    const validKey = OPENLIBRARY_KEY_RE.test(key);
    const workCount = Number.isFinite(doc.work_count) ? doc.work_count : 0;
    const topWork = cleanText(doc.top_work || "", 120);
    const parts = [`${workCount.toLocaleString("en-US")} works`];
    if (topWork) parts.push(`Top: ${topWork}`);
    return {
      title: name || "Open Library Author",
      handle: validKey ? key : "",
      url: validKey ? `https://openlibrary.org/authors/${key}` : "",
      snippet: parts.join(" · "),
      meta: cleanText(doc.birth_date ? `b. ${doc.birth_date}` : "Author", 40),
      score: computeScore(query, name, topWork, workCount > 0 ? 0.03 : 0)
    };
  });
  return { items };
}

async function lookupDevTo(query) {
  const isHandle = HANDLE_RE.test(query);
  const normalized = query.toLowerCase();

  if (isHandle) {
    const articles = await fetchJson(
      `https://dev.to/api/articles?username=${encodeURIComponent(normalized)}&per_page=5`
    );
    if (Array.isArray(articles) && articles.length > 0) {
      return {
        items: articles.slice(0, 5).map((art) => {
          const username = cleanText(art.user?.username || normalized, 60);
          return {
            title: cleanText(art.title, 150) || "DEV.to Article",
            handle: username ? `@${username}` : "",
            url: art.url,
            snippet: cleanText(art.description || "Published article on DEV.to.", 220),
            meta: art.published_at ? cleanText(art.published_at.slice(0, 10), 20) : "Article",
            score: computeScore(query, username, art.title || "", 0.06)
          };
        }),
        note: `Matched username @${normalized}`
      };
    }

    // Fallback to user profile check for handles without published articles
    try {
      const user = await fetchJson(
        `https://dev.to/api/users/by_username?url=${encodeURIComponent(normalized)}`
      );
      if (user?.username) {
        const username = cleanText(user.username, 60);
        return {
          items: [
            {
              title: cleanText(user.name || username, 120),
              handle: `@${username}`,
              url: `https://dev.to/${encodeURIComponent(username)}`,
              snippet: cleanText(user.summary || "Public DEV.to developer profile.", 220),
              meta: "Profile",
              score: computeScore(query, username, user.name || "", 0.06)
            }
          ],
          note: "Matched profile (no recent articles)"
        };
      }
    } catch {
      // 404 simply means no DEV.to user for this handle; fall through to tag lookup.
    }
  }

  const tag = normalized.replace(/[^a-z0-9]/g, "").slice(0, 30);
  if (!tag) return { items: [], note: "No tag-safe term for DEV.to lookup" };

  const tagged = await fetchJson(
    `https://dev.to/api/articles?tag=${encodeURIComponent(tag)}&per_page=5`
  );
  const rawItems = Array.isArray(tagged) ? tagged : [];
  return {
    items: rawItems.slice(0, 5).map((art) => {
      const username = cleanText(art.user?.username || "", 60);
      return {
        title: cleanText(art.title, 150) || "DEV.to Article",
        handle: username ? `@${username}` : "",
        url: art.url,
        snippet: cleanText(art.description || "DEV.to tag match.", 220),
        meta: `tag:#${tag}`,
        score: computeScore(query, art.title || "", `${username} ${art.description || ""}`, -0.08)
      };
    }),
    note: isHandle ? `No user found; fell back to tag #${tag}` : `Tag search: #${tag}`
  };
}

function buildGravatarPassive(email) {
  if (!email) {
    return {
      items: [],
      note: "Optional email not provided (passive local SHA-256 only)."
    };
  }
  const hash = createHash("sha256").update(email).digest("hex");
  return {
    items: [
      {
        title: "Gravatar Profile Link (SHA-256)",
        handle: `sha256:${hash.slice(0, 12)}…`,
        url: `https://gravatar.com/${hash}`,
        snippet:
          "Passive link derived locally with SHA-256. No request was sent to Gravatar and the email address is not echoed or stored.",
        meta: "Passive hash",
        score: 0.72,
        passive: true
      },
      {
        title: "Gravatar Avatar Endpoint (SHA-256, d=404)",
        handle: `sha256:${hash.slice(0, 12)}…`,
        url: `https://www.gravatar.com/avatar/${hash}?d=404&s=256`,
        snippet:
          "Open manually to check whether a public avatar exists (returns HTTP 404 if none is configured).",
        meta: "Passive check",
        score: 0.65,
        passive: true
      }
    ],
    note: "Computed locally via SHA-256; email discarded after hashing."
  };
}

export default async function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return sendJson(res, 405, {
      error: "method_not_allowed",
      message: "Only GET requests are supported."
    });
  }

  const raw = parseQueryParams(req);
  const qCheck = validateQuery(raw.q);
  if (!qCheck.ok) {
    return sendJson(res, 400, {
      error: "invalid_query",
      message: qCheck.message
    });
  }

  const emailCheck = validateEmail(raw.email);
  if (!emailCheck.ok) {
    return sendJson(res, 400, {
      error: "invalid_email",
      message: emailCheck.message
    });
  }

  const query = qCheck.value;
  const email = emailCheck.value;

  const jobs = [
    runSource({ id: "github", label: "GitHub", category: "code" }, () => lookupGitHub(query)),
    runSource({ id: "wikipedia", label: "Wikipedia", category: "knowledge" }, () => lookupWikipedia(query)),
    runSource({ id: "openalex", label: "OpenAlex", category: "academic" }, () => lookupOpenAlex(query)),
    runSource({ id: "crossref", label: "Crossref", category: "academic" }, () => lookupCrossref(query)),
    runSource({ id: "stackexchange", label: "Stack Exchange", category: "code" }, () => lookupStackExchange(query)),
    runSource({ id: "hackernews", label: "Hacker News", category: "community" }, () => lookupHackerNews(query)),
    runSource({ id: "openlibrary", label: "Open Library", category: "knowledge" }, () => lookupOpenLibrary(query)),
    runSource({ id: "devto", label: "DEV.to", category: "code" }, () => lookupDevTo(query)),
    runSource({ id: "gravatar", label: "Gravatar (SHA-256)", category: "identity" }, async () =>
      buildGravatarPassive(email)
    )
  ];

  const settled = await Promise.all(jobs);
  const sources = settled.map((entry) => entry.source);
  const results = settled
    .flatMap((entry) => entry.items)
    .sort((a, b) => b.score - a.score || a.title.localeCompare(b.title));

  return sendJson(res, 200, {
    query,
    email_hash_checked: Boolean(email),
    generated_at: new Date().toISOString(),
    sources,
    results,
    limitations: LIMITATIONS
  });
}
