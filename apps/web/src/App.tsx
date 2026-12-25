import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, DragEvent, FormEvent } from 'react';
import {
  encodeFileToBase64,
  exportScan,
  getDoctor,
  getHealth,
  getScan,
  getTransportLabel,
  listScans,
  runOllamaSummary,
  safeExternalUrl,
  startScan,
  triageEntity,
  triggerTextDownload,
  uploadFile,
} from './api';
import { EntityGraph } from './components/EntityGraph';
import { LoopstackCursor } from './components/LoopstackCursor';
import type {
  BridgeName,
  ConsoleTab,
  DoctorCheck,
  ExportFormat,
  HealthResponse,
  Observation,
  OllamaSummaryResponse,
  PhoneRegion,
  ScanDetail,
  ScanSummary,
  StartScanRequest,
  TriageState,
  Verdict,
} from './types';

const HERO_LINES = [
  ['Passive', 'intelligence,'],
  ['distilled', 'in', 'silence.'],
];

const WORDMARK_LETTERS = 'PrismOSINT'.split('');

const TOP_GRADIENT_URL =
  'https://api.getlayers.ai/storage/v1/object/public/public/assets/loopstack-f8c64439bf/black_gradient.svg';
const BG_VIDEO_URL =
  'https://api.getlayers.ai/storage/v1/object/public/public/assets/loopstack-f8c64439bf/flower.mp4';

const BRIDGE_NAMES: BridgeName[] = ['maigret', 'user-scanner', 'sherlock', 'phonsint'];
const PHONE_REGIONS: PhoneRegion[] = ['IN', 'US', 'GB', 'DE', 'FR'];
const VERDICT_FILTERS: Verdict[] = [
  'confirmed',
  'candidate',
  'conflicting',
  'not_found',
  'blocked',
  'skipped',
  'error',
];
const EXPORT_FORMATS: Array<{ fmt: ExportFormat; label: string; desc: string }> = [
  { fmt: 'json', label: 'JSON', desc: 'Full structured bundle' },
  { fmt: 'csv', label: 'CSV', desc: 'Spreadsheet observations' },
  { fmt: 'html', label: 'HTML', desc: 'Self-contained report' },
  { fmt: 'md', label: 'MD', desc: 'Markdown brief' },
  { fmt: 'gexf', label: 'GEXF', desc: 'Gephi graph export' },
  { fmt: 'graphml', label: 'GraphML', desc: 'NetworkX / yEd graph' },
  { fmt: 'cypher', label: 'Cypher', desc: 'Neo4j import script' },
];

const ALLOWED_UPLOAD_EXT = new Set([
  'pdf',
  'pptx',
  'docx',
  'png',
  'jpg',
  'jpeg',
  'webp',
  'gif',
]);

function formatTimestamp(iso: string): string {
  try {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return iso;
    return date.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export default function App() {
  const [consoleOpen, setConsoleOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<ConsoleTab>('scanner');
  const [topGradHidden, setTopGradHidden] = useState(false);
  const [videoFailed, setVideoFailed] = useState(false);

  // Backend telemetry & scan data
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [doctorChecks, setDoctorChecks] = useState<DoctorCheck[]>([]);
  const [doctorLoading, setDoctorLoading] = useState(false);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [scanDetail, setScanDetail] = useState<ScanDetail | null>(null);
  const [pollingScanId, setPollingScanId] = useState<string | null>(null);

  // Scanner form state
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [phone, setPhone] = useState('');
  const [region, setRegion] = useState<PhoneRegion>('US');
  const [fullName, setFullName] = useState('');
  const [domain, setDomain] = useState('');
  const [place, setPlace] = useState('');
  const [docPath, setDocPath] = useState('');
  const [uploadedName, setUploadedName] = useState<string | null>(null);
  const [isDraggingFile, setIsDraggingFile] = useState(false);
  const [uploadBusy, setUploadBusy] = useState(false);
  const [excludesCsv, setExcludesCsv] = useState('');
  const [selectedBridges, setSelectedBridges] = useState<Record<BridgeName, boolean>>({
    maigret: false,
    'user-scanner': false,
    sherlock: false,
    phonsint: false,
  });
  const [bridgeTimeout, setBridgeTimeout] = useState(180);
  const [dryRun, setDryRun] = useState(false);
  const [scanSubmitting, setScanSubmitting] = useState(false);

  // Feed & diagnostics drawer
  const [verdictFilter, setVerdictFilter] = useState<Verdict | 'all'>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedObsId, setSelectedObsId] = useState<string | null>(null);

  // Graph selection & triage
  const [selectedEntityId, setSelectedEntityId] = useState<string | null>(null);
  const [triageBusyId, setTriageBusyId] = useState<string | null>(null);

  // Exports & Ollama
  const [exportBusy, setExportBusy] = useState<ExportFormat | null>(null);
  const [ollamaModel, setOllamaModel] = useState('qwen2.5:1.5b');
  const [ollamaBusy, setOllamaBusy] = useState(false);
  const [ollamaResult, setOllamaResult] = useState<OllamaSummaryResponse | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const exportsSectionRef = useRef<HTMLElement | null>(null);

  const transportLabel = useMemo(() => getTransportLabel(), []);

  const doctorMap = useMemo(() => {
    const map = new Map<string, DoctorCheck>();
    for (const check of doctorChecks) {
      map.set(check.name.toLowerCase(), check);
    }
    return map;
  }, [doctorChecks]);

  const loadScanDetail = useCallback(async (scanId: string) => {
    try {
      const detail = await getScan(scanId);
      setScanDetail(detail);
      setActiveScanId(scanId);
      setApiError(null);
      return detail;
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Failed to load scan details.');
      return null;
    }
  }, []);

  const refreshDoctor = useCallback(async () => {
    setDoctorLoading(true);
    try {
      const checks = await getDoctor();
      setDoctorChecks(checks);
      setApiError(null);
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Failed to reach /api/doctor.');
    } finally {
      setDoctorLoading(false);
    }
  }, []);

  const refreshBootstrap = useCallback(async () => {
    try {
      const [h, checks, list] = await Promise.all([
        getHealth().catch(() => null),
        getDoctor().catch(() => []),
        listScans().catch(() => []),
      ]);
      if (h) setHealth(h);
      setDoctorChecks(checks);
      setScans(list);
      setApiError(null);
      if (list.length > 0 && !activeScanId) {
        const firstId = list[0].scan_id;
        setActiveScanId(firstId);
        const detail = await getScan(firstId).catch(() => null);
        if (detail) setScanDetail(detail);
      }
    } catch (err) {
      setApiError(
        err instanceof Error
          ? err.message
          : 'Local PrismOSINT backend is not reachable.'
      );
    }
  }, [activeScanId]);

  useEffect(() => {
    if (consoleOpen) {
      void refreshBootstrap();
    }
  }, [consoleOpen, refreshBootstrap]);

  // Global keyboard shortcuts: '/' opens overlay, 'Escape' closes it
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && consoleOpen) {
        e.preventDefault();
        setConsoleOpen(false);
        return;
      }
      if (e.key === '/' && !consoleOpen && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const target = e.target as HTMLElement | null;
        const tag = target?.tagName?.toLowerCase();
        const isEditable =
          tag === 'input' ||
          tag === 'textarea' ||
          tag === 'select' ||
          Boolean(target?.isContentEditable);
        if (!isEditable) {
          e.preventDefault();
          setActiveTab('scanner');
          setConsoleOpen(true);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [consoleOpen]);

  // Poll active running scan until complete
  useEffect(() => {
    if (!pollingScanId) return;
    let cancelled = false;
    const timer = window.setInterval(async () => {
      if (cancelled) return;
      const detail = await getScan(pollingScanId).catch(() => null);
      if (!detail || cancelled) return;
      setScanDetail(detail);
      setActiveScanId(pollingScanId);
      if (detail.summary.status !== 'running' && detail.summary.status !== 'pending') {
        setPollingScanId(null);
        setStatusBanner(
          `Scan ${pollingScanId} ${detail.summary.status}: ${detail.entities.length} entities, ${detail.observations.length} observations.`
        );
        const list = await listScans().catch(() => null);
        if (list && !cancelled) setScans(list);
      }
    }, 1500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [pollingScanId]);

  const openConsole = (tab: ConsoleTab, focusExports = false) => {
    setActiveTab(tab);
    setConsoleOpen(true);
    if (focusExports) {
      window.setTimeout(() => {
        exportsSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 120);
    }
  };

  const handleUploadLocalFile = async (file: File) => {
    const dotIdx = file.name.lastIndexOf('.');
    const ext = dotIdx >= 0 ? file.name.slice(dotIdx + 1).toLowerCase() : '';
    if (!ALLOWED_UPLOAD_EXT.has(ext)) {
      setApiError(
        `Unsupported file extension ".${ext || 'none'}". Use PDF, PPTX, DOCX, PNG, JPG, WEBP, or GIF.`
      );
      return;
    }
    setUploadBusy(true);
    setApiError(null);
    try {
      const b64 = await encodeFileToBase64(file);
      const res = await uploadFile(file.name, b64);
      setDocPath(res.path);
      setUploadedName(res.filename);
      setStatusBanner(`Uploaded "${res.filename}" for local metadata inspection.`);
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'File upload failed.');
    } finally {
      setUploadBusy(false);
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDraggingFile(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void handleUploadLocalFile(file);
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void handleUploadLocalFile(file);
    e.target.value = '';
  };

  const handleToggleBridge = (name: BridgeName) => {
    setSelectedBridges((prev) => ({ ...prev, [name]: !prev[name] }));
  };

  const handleStartScan = async (e: FormEvent) => {
    e.preventDefault();
    const hasSeed =
      username.trim() ||
      email.trim() ||
      phone.trim() ||
      fullName.trim() ||
      domain.trim() ||
      place.trim() ||
      docPath.trim();

    if (!hasSeed) {
      setApiError('Provide at least one seed (username, email, phone, name, domain, place, or file).');
      return;
    }

    const bridges = BRIDGE_NAMES.filter((b) => selectedBridges[b]);
    const excludes = excludesCsv
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const payload: StartScanRequest = {
      username: username.trim() || undefined,
      email: email.trim() || undefined,
      phone: phone.trim() || undefined,
      name: fullName.trim() || undefined,
      domain: domain.trim() || undefined,
      place: place.trim() || undefined,
      // Also map place through seed_type/seed_value for prism-cli StartScanBody compatibility
      seed_type: place.trim() ? 'geo_place' : undefined,
      seed_value: place.trim() || undefined,
      region,
      doc_path: docPath.trim() || undefined,
      excludes,
      max_depth: 2,
      bridge_timeout: Math.max(10, Math.min(600, Number(bridgeTimeout) || 180)),
      dry_run: dryRun,
      allow_loud: false,
      include_bridges: bridges.length > 0,
      bridges,
    };

    setScanSubmitting(true);
    setApiError(null);
    setStatusBanner(null);
    try {
      const res = await startScan(payload);
      setActiveScanId(res.scan_id);
      setPollingScanId(res.scan_id);
      setSelectedEntityId(null);
      setSelectedObsId(null);
      setStatusBanner(
        `Scan ${res.scan_id} launched (${dryRun ? 'dry-run' : 'live passive'}, SILENT-ONLY locked).`
      );
      const updatedList = await listScans().catch(() => null);
      if (updatedList) setScans(updatedList);
      setActiveTab('feed');
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Failed to start scan.');
    } finally {
      setScanSubmitting(false);
    }
  };

  const handleTriage = async (entityId: string, state: TriageState) => {
    setTriageBusyId(entityId);
    setApiError(null);
    try {
      await triageEntity(entityId, state);
      setScanDetail((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          entities: prev.entities.map((ent) =>
            ent.id === entityId ? { ...ent, triage_state: state } : ent
          ),
        };
      });
      setStatusBanner(`Persisted triage "${state}" for ${entityId}.`);
    } catch (err) {
      setApiError(err instanceof Error ? err.message : 'Failed to persist triage.');
    } finally {
      setTriageBusyId(null);
    }
  };

  const handleExport = async (fmt: ExportFormat) => {
    if (!activeScanId) {
      setApiError('Select or run a scan before exporting.');
      return;
    }
    setExportBusy(fmt);
    setApiError(null);
    try {
      const content = await exportScan(activeScanId, fmt);
      triggerTextDownload(content, `${activeScanId}.${fmt}`, fmt);
      setStatusBanner(`Downloaded ${activeScanId}.${fmt}.`);
    } catch (err) {
      setApiError(err instanceof Error ? err.message : `Export ${fmt} failed.`);
    } finally {
      setExportBusy(null);
    }
  };

  const handleOllamaBrief = async () => {
    if (!activeScanId) {
      setApiError('Select or run a scan before generating an Ollama brief.');
      return;
    }
    setOllamaBusy(true);
    setApiError(null);
    try {
      const res = await runOllamaSummary(activeScanId, ollamaModel.trim() || 'qwen2.5:1.5b');
      setOllamaResult(res);
    } catch (err) {
      setOllamaResult({
        enabled: false,
        model: ollamaModel,
        summary: '',
        error:
          err instanceof Error
            ? err.message
            : 'Local Ollama not reachable at 127.0.0.1:11434.',
      });
    } finally {
      setOllamaBusy(false);
    }
  };

  const observations = scanDetail?.observations ?? [];
  const verdictCounts = useMemo(() => {
    const counts: Record<string, number> = { all: observations.length };
    for (const v of VERDICT_FILTERS) counts[v] = 0;
    for (const obs of observations) {
      counts[obs.verdict] = (counts[obs.verdict] ?? 0) + 1;
    }
    return counts;
  }, [observations]);

  const filteredObservations = useMemo(() => {
    const needle = searchTerm.trim().toLowerCase();
    return observations.filter((obs) => {
      if (verdictFilter !== 'all' && obs.verdict !== verdictFilter) return false;
      if (!needle) return true;
      return (
        obs.value.toLowerCase().includes(needle) ||
        obs.source_tool.toLowerCase().includes(needle) ||
        obs.module.toLowerCase().includes(needle) ||
        obs.diagnostic_reason.toLowerCase().includes(needle)
      );
    });
  }, [observations, verdictFilter, searchTerm]);

  const selectedObs: Observation | null = useMemo(() => {
    if (!selectedObsId) return filteredObservations[0] ?? null;
    return observations.find((o) => o.id === selectedObsId) ?? null;
  }, [selectedObsId, filteredObservations, observations]);

  const jumpToGraphEntity = (entityId: string) => {
    setSelectedEntityId(entityId);
    setActiveTab('graph');
  };

  return (
    <div className="loopstack-shell">
      {/* Layer 1: Background flower video backed by pure-CSS dark + neon radial fallback */}
      <div className="bg-stage" aria-hidden="true">
        {!videoFailed && (
          <video
            id="bg-video"
            autoPlay
            muted
            loop
            playsInline
            onError={() => setVideoFailed(true)}
          >
            <source src={BG_VIDEO_URL} type="video/mp4" />
          </video>
        )}
        <div className="bg-vignette" />
      </div>

      {/* Layer 2: Top gradient SVG */}
      {!topGradHidden && (
        <img
          id="top-gradient"
          src={TOP_GRADIENT_URL}
          alt=""
          aria-hidden="true"
          onError={() => setTopGradHidden(true)}
        />
      )}

      {/* Layer 3: Hero centered near top */}
      <header className="hero-section">
        <h1 className="hero-headline" aria-label="Passive intelligence, distilled in silence.">
          {HERO_LINES.map((words, lineIdx) => (
            <span key={lineIdx} className="hero-line">
              {words.map((word, wordIdx) => {
                const index = lineIdx * 2 + wordIdx;
                return (
                  <span key={`${lineIdx}-${wordIdx}`} className="word-mask">
                    <span
                      className="word-reveal"
                      style={{ animationDelay: `${0.12 + index * 0.1}s` }}
                    >
                      {word}
                    </span>
                  </span>
                );
              })}
            </span>
          ))}
        </h1>

        <button
          type="button"
          className="cta-pill"
          onClick={() => openConsole('scanner')}
        >
          <span className="pulse-dot-wrap" aria-hidden="true">
            <span className="pulse-wave" />
            <span className="pulse-dot" />
          </span>
          <span>Open Investigation Console</span>
        </button>
      </header>

      {/* Layer 4: Centered fixed footer */}
      <footer className="loopstack-footer">
        <div className="footer-top-row">
          <span className="footer-title">Stay in Touch</span>
          <span className="footer-title footer-title--right">Think. Build. Repeat.</span>
        </div>
        <div className="footer-divider" role="presentation" />
        <div className="footer-bottom-row">
          <div className="footer-socials" aria-label="Social links">
            <a
              href="https://www.linkedin.com"
              target="_blank"
              rel="noopener noreferrer"
              className="social-icon-link"
              aria-label="LinkedIn"
            >
              <svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true">
                <path d="M6.94 8.5H3.56V19.5H6.94V8.5ZM5.25 3.5C4.14 3.5 3.25 4.39 3.25 5.5C3.25 6.6 4.14 7.5 5.25 7.5C6.35 7.5 7.25 6.6 7.25 5.5C7.25 4.39 6.35 3.5 5.25 3.5ZM20.44 13.02C20.44 9.88 18.76 8.22 16.17 8.22C14.37 8.22 13.48 9.21 13.01 9.96V8.5H9.64C9.68 9.48 9.64 19.5 9.64 19.5H13.01V13.36C13.01 13.02 13.04 12.69 13.14 12.45C13.41 11.78 14.03 11.09 15.07 11.09C16.41 11.09 17.07 12.11 17.07 13.61V19.5H20.44V13.02Z" />
              </svg>
            </a>
            <a
              href="https://x.com"
              target="_blank"
              rel="noopener noreferrer"
              className="social-icon-link"
              aria-label="X"
            >
              <svg viewBox="0 0 24 24" width="17" height="17" fill="currentColor" aria-hidden="true">
                <path d="M18.244 2.25H21.552L14.325 10.51L22.827 21.75H16.17L10.956 14.933L4.99 21.75H1.68L9.41 12.915L1.254 2.25H8.08L12.793 8.481L18.244 2.25ZM17.083 19.77H18.916L7.084 4.126H5.117L17.083 19.77Z" />
              </svg>
            </a>
            <a
              href="https://www.instagram.com"
              target="_blank"
              rel="noopener noreferrer"
              className="social-icon-link"
              aria-label="Instagram"
            >
              <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <rect x="3" y="3" width="18" height="18" rx="5" />
                <circle cx="12" cy="12" r="4" />
                <circle cx="17.4" cy="6.6" r="1" fill="currentColor" stroke="none" />
              </svg>
            </a>
          </div>

          <nav className="footer-nav" aria-label="Primary console sections">
            <button
              type="button"
              className="footer-nav-link"
              onClick={() => openConsole('scanner')}
            >
              Scanner
            </button>
            <button
              type="button"
              className="footer-nav-link"
              onClick={() => openConsole('graph')}
            >
              Graph
            </button>
            <button
              type="button"
              className="footer-nav-link"
              onClick={() => openConsole('docs')}
            >
              Docs
            </button>
            <button
              type="button"
              className="footer-nav-link"
              onClick={() => openConsole('docs', true)}
            >
              Exports
            </button>
          </nav>

          <span className="footer-copyright">© 2026 PrismOSINT</span>
        </div>
      </footer>

      {/* Layer 5: Giant bottom wordmark */}
      <div className="wordmark-wrap" aria-hidden="true">
        <div className="wordmark-text">
          {WORDMARK_LETTERS.map((letter, idx) => (
            <span key={`${letter}-${idx}`} className="letter-mask">
              <span
                className="letter-reveal"
                style={{ animationDelay: `${0.15 + idx * 0.09}s` }}
              >
                {letter}
              </span>
            </span>
          ))}
        </div>
      </div>

      {/* Layer 6: Custom LERP cursor (hidden on touch/coarse pointers and inside console overlay) */}
      <LoopstackCursor active={!consoleOpen} />

      {/* Layer 7: Functional Frosted-Glass Investigation Console Overlay */}
      {consoleOpen && (
        <div
          className="console-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="PrismOSINT Investigation Console"
          onClick={() => setConsoleOpen(false)}
        >
          <div
            className="console-modal"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="console-header">
              <div className="console-brand">
                <span className="console-brand-dot" aria-hidden="true" />
                <span className="console-brand-name">PrismOSINT Console</span>
                <span className="opsec-badge" title="Loud modules are locked off in this UI.">
                  SILENT-ONLY
                </span>
                <span className="transport-pill">
                  {transportLabel}
                  {health?.status === 'ok' ? ' · online' : ''}
                </span>
              </div>

              <div className="console-header-actions">
                <label className="scan-select-wrap">
                  <span className="sr-only">Active scan</span>
                  <select
                    className="console-select console-select--compact"
                    value={activeScanId ?? ''}
                    onChange={(e) => {
                      const nextId = e.target.value;
                      if (nextId) {
                        setSelectedEntityId(null);
                        setSelectedObsId(null);
                        void loadScanDetail(nextId);
                      }
                    }}
                  >
                    {scans.length === 0 ? (
                      <option value="">No persisted scans yet</option>
                    ) : (
                      scans.map((s) => (
                        <option key={s.scan_id} value={s.scan_id}>
                          {s.scan_id} ({s.observation_count} obs · {s.status})
                        </option>
                      ))
                    )}
                  </select>
                </label>

                <button
                  type="button"
                  className="icon-close-btn"
                  onClick={() => setConsoleOpen(false)}
                  aria-label="Close console overlay"
                >
                  ×
                </button>
              </div>
            </div>

            <div className="console-tabs" role="tablist" aria-label="Console views">
              {(
                [
                  { id: 'scanner', label: 'Scanner' },
                  { id: 'feed', label: `Feed (${observations.length})` },
                  { id: 'graph', label: `Graph (${scanDetail?.entities.length ?? 0})` },
                  { id: 'docs', label: 'Docs & Exports' },
                ] as Array<{ id: ConsoleTab; label: string }>
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.id}
                  className={`console-tab ${activeTab === tab.id ? 'console-tab--active' : ''}`}
                  onClick={() => setActiveTab(tab.id)}
                >
                  {tab.label}
                </button>
              ))}
              {pollingScanId && (
                <span className="running-indicator">
                  <span className="running-dot" />
                  Running {pollingScanId}…
                </span>
              )}
            </div>

            {(apiError || statusBanner) && (
              <div className="console-alerts">
                {apiError && (
                  <div className="alert-bar alert-bar--error" role="alert">
                    <span>{apiError}</span>
                    <button
                      type="button"
                      className="alert-dismiss"
                      onClick={() => setApiError(null)}
                      aria-label="Dismiss error"
                    >
                      ×
                    </button>
                  </div>
                )}
                {statusBanner && !apiError && (
                  <div className="alert-bar alert-bar--ok" role="status">
                    <span>{statusBanner}</span>
                    <button
                      type="button"
                      className="alert-dismiss"
                      onClick={() => setStatusBanner(null)}
                      aria-label="Dismiss status"
                    >
                      ×
                    </button>
                  </div>
                )}
              </div>
            )}

            <div className="console-body">
              {/* TAB: SCANNER */}
              {activeTab === 'scanner' && (
                <form className="scanner-grid" onSubmit={handleStartScan}>
                  <div className="panel-card scanner-main">
                    <div className="panel-head">
                      <h2 className="panel-title">Multi-Seed Passive Reconnaissance</h2>
                      <p className="panel-sub">
                        Combine public selectors, upload local documents for metadata inspection, and run bounded silent-only checks.
                      </p>
                    </div>

                    <div className="field-grid">
                      <label className="field">
                        <span className="field-label">Username</span>
                        <input
                          type="text"
                          className="console-input"
                          placeholder="e.g. octocat"
                          value={username}
                          onChange={(e) => setUsername(e.target.value)}
                        />
                      </label>

                      <label className="field">
                        <span className="field-label">Email</span>
                        <input
                          type="email"
                          className="console-input"
                          placeholder="e.g. alice@example.org"
                          value={email}
                          onChange={(e) => setEmail(e.target.value)}
                        />
                      </label>

                      <label className="field field--phone">
                        <span className="field-label">Phone &amp; Region</span>
                        <div className="phone-row">
                          <select
                            className="console-select region-select"
                            value={region}
                            aria-label="Phone region"
                            onChange={(e) => setRegion(e.target.value as PhoneRegion)}
                          >
                            {PHONE_REGIONS.map((r) => (
                              <option key={r} value={r}>
                                {r}
                              </option>
                            ))}
                          </select>
                          <input
                            type="tel"
                            className="console-input"
                            placeholder="+1 555 234 5678"
                            value={phone}
                            onChange={(e) => setPhone(e.target.value)}
                          />
                        </div>
                      </label>

                      <label className="field">
                        <span className="field-label">Full Name</span>
                        <input
                          type="text"
                          className="console-input"
                          placeholder="e.g. Ada Lovelace"
                          value={fullName}
                          onChange={(e) => setFullName(e.target.value)}
                        />
                      </label>

                      <label className="field">
                        <span className="field-label">Domain</span>
                        <input
                          type="text"
                          className="console-input"
                          placeholder="e.g. example.org"
                          value={domain}
                          onChange={(e) => setDomain(e.target.value)}
                        />
                      </label>

                      <label className="field">
                        <span className="field-label">Place</span>
                        <input
                          type="text"
                          className="console-input"
                          placeholder="e.g. Bengaluru, IN"
                          value={place}
                          onChange={(e) => setPlace(e.target.value)}
                        />
                      </label>
                    </div>

                    <div className="honest-note" role="note">
                      <span className="honest-note-dot" aria-hidden="true" />
                      <span>
                        <strong>Honest OSINT limit:</strong> Phone numbers are parsed offline (E.164/carrier/region) and checked passively. Phone lookups cannot expose private or unlinked social handles.
                      </span>
                    </div>

                    <div
                      className={`dropzone ${isDraggingFile ? 'dropzone--active' : ''}`}
                      onDragOver={(e) => {
                        e.preventDefault();
                        setIsDraggingFile(true);
                      }}
                      onDragLeave={() => setIsDraggingFile(false)}
                      onDrop={handleDrop}
                      onClick={() => fileInputRef.current?.click()}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          fileInputRef.current?.click();
                        }
                      }}
                    >
                      <input
                        ref={fileInputRef}
                        type="file"
                        accept=".pdf,.pptx,.docx,.png,.jpg,.jpeg,.webp,.gif"
                        className="sr-only"
                        onChange={handleFileChange}
                      />
                      <span className="dropzone-title">
                        {uploadBusy
                          ? 'Uploading locally…'
                          : uploadedName
                            ? `Attached: ${uploadedName}`
                            : 'Drop local .pptx / .pdf / .docx / image here'}
                      </span>
                      <span className="dropzone-sub">
                        {docPath
                          ? docPath
                          : 'Or click to browse — encoded to base64 and sent only to your local backend (/api/upload).'}
                      </span>
                    </div>

                    <div className="field-grid field-grid--secondary">
                      <label className="field">
                        <span className="field-label">--exclude (comma-separated)</span>
                        <input
                          type="text"
                          className="console-input"
                          placeholder="e.g. false_alias, unrelated.example"
                          value={excludesCsv}
                          onChange={(e) => setExcludesCsv(e.target.value)}
                        />
                      </label>

                      <label className="field">
                        <span className="field-label">Bridge timeout (seconds)</span>
                        <input
                          type="number"
                          min={10}
                          max={600}
                          className="console-input"
                          value={bridgeTimeout}
                          onChange={(e) => setBridgeTimeout(Number(e.target.value))}
                        />
                      </label>
                    </div>
                  </div>

                  <div className="panel-card scanner-side">
                    <div className="side-block">
                      <div className="section-label">Optional CLI Bridges</div>
                      <div className="bridge-list">
                        {BRIDGE_NAMES.map((name) => {
                          const check = doctorMap.get(name);
                          const isOk = check?.status === 'ok';
                          return (
                            <label key={name} className="bridge-row">
                              <span className="bridge-check-left">
                                <input
                                  type="checkbox"
                                  checked={selectedBridges[name]}
                                  onChange={() => handleToggleBridge(name)}
                                />
                                <span className="bridge-name">{name}</span>
                              </span>
                              <span
                                className={`doctor-badge ${isOk ? 'doctor-badge--ok' : 'doctor-badge--missing'}`}
                              >
                                {isOk ? 'ready' : check ? 'missing' : 'unknown'}
                              </span>
                            </label>
                          );
                        })}
                      </div>
                    </div>

                    <div className="side-block">
                      <div className="section-label">Execution Controls</div>
                      <label className="toggle-row">
                        <input
                          type="checkbox"
                          checked={dryRun}
                          onChange={(e) => setDryRun(e.target.checked)}
                        />
                        <span>Dry-Run preview mode</span>
                      </label>
                      <div className="opsec-lock-row">
                        <span className="opsec-badge">SILENT-ONLY LOCKED</span>
                        <span className="muted-copy">
                          Active/loud probes are hard-disabled in this console.
                        </span>
                      </div>
                    </div>

                    <div className="side-block">
                      <button
                        type="submit"
                        disabled={scanSubmitting || uploadBusy}
                        className="primary-action-btn"
                      >
                        <span className="pulse-dot pulse-dot--btn" aria-hidden="true" />
                        <span>{scanSubmitting ? 'Launching…' : 'Launch Bounded Scan'}</span>
                      </button>
                    </div>

                    <div className="side-block side-block--grow">
                      <div className="section-label">
                        Recent Scans ({scans.length})
                      </div>
                      <div className="recent-scans-list">
                        {scans.length === 0 ? (
                          <p className="muted-copy">
                            No scans recorded yet. Launch one above or run <code>prism demo</code>.
                          </p>
                        ) : (
                          scans.slice(0, 8).map((s) => (
                            <button
                              key={s.scan_id}
                              type="button"
                              className={`recent-scan-item ${activeScanId === s.scan_id ? 'is-active' : ''}`}
                              onClick={() => {
                                setSelectedEntityId(null);
                                setSelectedObsId(null);
                                void loadScanDetail(s.scan_id);
                              }}
                            >
                              <div className="recent-scan-top">
                                <code>{s.scan_id}</code>
                                <span className={`status-tag status-tag--${s.status}`}>
                                  {s.status}
                                </span>
                              </div>
                              <div className="recent-scan-meta">
                                {s.entity_count} ent · {s.observation_count} obs ·{' '}
                                {formatTimestamp(s.started_at)}
                              </div>
                            </button>
                          ))
                        )}
                      </div>
                    </div>
                  </div>
                </form>
              )}

              {/* TAB: FEED */}
              {activeTab === 'feed' && (
                <div className="feed-layout">
                  <div className="feed-main">
                    <div className="feed-toolbar">
                      <div className="filter-pills" role="group" aria-label="Filter by verdict">
                        <button
                          type="button"
                          className={`chip-btn ${verdictFilter === 'all' ? 'chip-btn--active' : ''}`}
                          onClick={() => setVerdictFilter('all')}
                        >
                          all ({verdictCounts.all ?? 0})
                        </button>
                        {VERDICT_FILTERS.map((v) => (
                          <button
                            key={v}
                            type="button"
                            className={`chip-btn chip-btn--${v} ${verdictFilter === v ? 'chip-btn--active' : ''}`}
                            onClick={() => setVerdictFilter(v)}
                          >
                            {v} ({verdictCounts[v] ?? 0})
                          </button>
                        ))}
                      </div>
                      <input
                        type="search"
                        className="console-input feed-search"
                        placeholder="Filter tool, value, or diagnostic…"
                        value={searchTerm}
                        onChange={(e) => setSearchTerm(e.target.value)}
                      />
                    </div>

                    <div className="feed-list">
                      {filteredObservations.length === 0 ? (
                        <div className="console-empty">
                          <p className="console-empty-title">No observations match.</p>
                          <p className="console-empty-sub">
                            Adjust verdict filters or launch a scan in the Scanner tab.
                          </p>
                        </div>
                      ) : (
                        filteredObservations.map((obs) => {
                          const isSelected = selectedObs?.id === obs.id;
                          return (
                            <button
                              key={obs.id}
                              type="button"
                              className={`obs-row ${isSelected ? 'obs-row--selected' : ''}`}
                              onClick={() => setSelectedObsId(obs.id)}
                            >
                              <div className="obs-row-top">
                                <span className={`verdict-badge verdict-badge--${obs.verdict}`}>
                                  {obs.verdict}
                                </span>
                                <span className="obs-tool">{obs.source_tool}</span>
                                <span className="obs-type">{obs.entity_type}</span>
                                <span className="obs-conf">
                                  {Math.round(obs.confidence_score * 100)}%
                                </span>
                              </div>
                              <div className="obs-value">{obs.value}</div>
                              <div className="obs-reason">{obs.diagnostic_reason}</div>
                            </button>
                          );
                        })
                      )}
                    </div>
                  </div>

                  <aside className="diag-drawer" aria-label="Bridge Diagnostics drawer">
                    <div className="panel-head">
                      <h3 className="drawer-title">Bridge Diagnostics</h3>
                      <p className="panel-sub">
                        Exact classifier reason and redacted raw snippet for the selected observation.
                      </p>
                    </div>
                    {!selectedObs ? (
                      <div className="console-empty console-empty--compact">
                        <p className="console-empty-sub">
                          Click any observation row to inspect its diagnostic evidence.
                        </p>
                      </div>
                    ) : (
                      <div className="diag-content">
                        <div className="diag-meta-grid">
                          <div>
                            <span className="field-label">Verdict</span>
                            <div>
                              <span className={`verdict-badge verdict-badge--${selectedObs.verdict}`}>
                                {selectedObs.verdict}
                              </span>
                            </div>
                          </div>
                          <div>
                            <span className="field-label">Source Tool</span>
                            <div className="mono-val">{selectedObs.source_tool}</div>
                          </div>
                          <div>
                            <span className="field-label">Module</span>
                            <div className="mono-val">{selectedObs.module}</div>
                          </div>
                          <div>
                            <span className="field-label">Confidence</span>
                            <div className="mono-val">
                              {(selectedObs.confidence_score * 100).toFixed(0)}%
                            </div>
                          </div>
                        </div>

                        <div className="drawer-section">
                          <div className="section-label">Diagnostic Reason</div>
                          <p className="diag-reason-box">{selectedObs.diagnostic_reason}</p>
                        </div>

                        {(() => {
                          const safeUrl = safeExternalUrl(
                            selectedObs.url ?? selectedObs.evidence.final_url
                          );
                          return safeUrl ? (
                            <div className="drawer-section">
                              <div className="section-label">Verified URL</div>
                              <a
                                href={safeUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="safe-url-link"
                              >
                                {safeUrl} ↗
                              </a>
                            </div>
                          ) : null;
                        })()}

                        <div className="drawer-section">
                          <div className="section-label">Redacted Raw Snippet</div>
                          <pre className="snippet-box snippet-box--tall">
                            {selectedObs.evidence.raw_snippet ||
                              'No redacted snippet captured for this observation.'}
                          </pre>
                        </div>

                        <button
                          type="button"
                          className="secondary-btn"
                          onClick={() => jumpToGraphEntity(selectedObs.input_entity_id)}
                        >
                          Inspect Entity in Graph →
                        </button>
                      </div>
                    )}
                  </aside>
                </div>
              )}

              {/* TAB: GRAPH */}
              {activeTab === 'graph' && (
                <EntityGraph
                  entities={scanDetail?.entities ?? []}
                  edges={scanDetail?.edges ?? []}
                  observations={scanDetail?.observations ?? []}
                  selectedEntityId={selectedEntityId}
                  onSelectEntity={setSelectedEntityId}
                  onTriage={handleTriage}
                  triageBusyId={triageBusyId}
                />
              )}

              {/* TAB: DOCS & EXPORTS */}
              {activeTab === 'docs' && (
                <div className="docs-grid">
                  <section className="panel-card">
                    <div className="panel-head panel-head--row">
                      <div>
                        <h2 className="panel-title">Live Runtime &amp; Bridge Doctor</h2>
                        <p className="panel-sub">
                          Status reported directly by <code>/api/doctor</code>.
                        </p>
                      </div>
                      <button
                        type="button"
                        className="chip-btn"
                        disabled={doctorLoading}
                        onClick={() => void refreshDoctor()}
                      >
                        {doctorLoading ? 'Checking…' : 'Refresh'}
                      </button>
                    </div>

                    <div className="doctor-table-wrap">
                      <table className="doctor-table">
                        <thead>
                          <tr>
                            <th>Component</th>
                            <th>Category</th>
                            <th>Status</th>
                            <th>Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {doctorChecks.length === 0 ? (
                            <tr>
                              <td colSpan={4} className="muted-cell">
                                No doctor diagnostics returned yet. Start <code>prism serve</code> or refresh.
                              </td>
                            </tr>
                          ) : (
                            doctorChecks.map((check) => (
                              <tr key={`${check.category}-${check.name}`}>
                                <td>
                                  <code>{check.name}</code>
                                </td>
                                <td className="mono-dim">{check.category}</td>
                                <td>
                                  <span
                                    className={`doctor-badge ${check.status === 'ok' ? 'doctor-badge--ok' : 'doctor-badge--missing'}`}
                                  >
                                    {check.status}
                                  </span>
                                </td>
                                <td>
                                  <div>{check.detail}</div>
                                  {check.hint && (
                                    <div className="doctor-hint">{check.hint}</div>
                                  )}
                                </td>
                              </tr>
                            ))
                          )}
                        </tbody>
                      </table>
                    </div>
                  </section>

                  <div className="docs-side-col">
                    <section className="panel-card" ref={exportsSectionRef}>
                      <div className="panel-head">
                        <h2 className="panel-title">One-Click Exports</h2>
                        <p className="panel-sub">
                          Active scan: <code>{activeScanId ?? 'none selected'}</code>
                        </p>
                      </div>

                      <div className="export-grid">
                        {EXPORT_FORMATS.map((item) => (
                          <button
                            key={item.fmt}
                            type="button"
                            disabled={!activeScanId || exportBusy !== null}
                            className="export-btn"
                            onClick={() => void handleExport(item.fmt)}
                          >
                            <span className="export-btn-fmt">
                              {exportBusy === item.fmt ? '…' : item.label}
                            </span>
                            <span className="export-btn-desc">{item.desc}</span>
                          </button>
                        ))}
                      </div>
                    </section>

                    <section className="panel-card">
                      <div className="panel-head">
                        <h2 className="panel-title">Opt-In Local Ollama Brief</h2>
                        <p className="panel-sub">
                          Loopback-only summarization at <code>127.0.0.1:11434</code>. Never sends data off-host.
                        </p>
                      </div>

                      <div className="ollama-controls">
                        <input
                          type="text"
                          className="console-input"
                          value={ollamaModel}
                          onChange={(e) => setOllamaModel(e.target.value)}
                          placeholder="qwen2.5:1.5b"
                          aria-label="Ollama model name"
                        />
                        <button
                          type="button"
                          className="secondary-btn"
                          disabled={!activeScanId || ollamaBusy}
                          onClick={() => void handleOllamaBrief()}
                        >
                          {ollamaBusy ? 'Summarizing…' : 'Ollama Brief'}
                        </button>
                      </div>

                      {ollamaResult && (
                        <div className="ollama-output">
                          {ollamaResult.enabled && ollamaResult.summary ? (
                            <pre className="snippet-box snippet-box--tall">
                              {ollamaResult.summary}
                            </pre>
                          ) : (
                            <p className="muted-copy">
                              {ollamaResult.error || 'Ollama returned an empty response.'}
                            </p>
                          )}
                        </div>
                      )}
                    </section>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
