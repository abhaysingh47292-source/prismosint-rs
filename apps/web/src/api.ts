import type {
  DoctorCheck,
  Entity,
  ExportFormat,
  HealthResponse,
  OllamaSummaryResponse,
  ScanDetail,
  ScanSummary,
  StartScanRequest,
  StartScanResponse,
  TriageResponse,
  TriageState,
  UploadResponse,
} from './types';

export function isTauri(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.__TAURI_INTERNALS__?.invoke === 'function'
  );
}

export function getTransportLabel(): 'Tauri IPC' | 'Local REST' {
  return isTauri() ? 'Tauri IPC' : 'Local REST';
}

async function tauriInvoke<T>(
  cmd: string,
  args?: Record<string, unknown>
): Promise<T> {
  const internals = window.__TAURI_INTERNALS__;
  if (!internals || typeof internals.invoke !== 'function') {
    throw new Error('Tauri IPC bridge unavailable.');
  }
  return internals.invoke<T>(cmd, args);
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const resp = await fetch(url, { ...init, headers });
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const payload = (await resp.json()) as { detail?: string; error?: string };
      if (payload?.detail) detail = payload.detail;
      else if (payload?.error) detail = payload.error;
    } catch {
      const text = await resp.text().catch(() => '');
      if (text.trim()) detail = text.trim().slice(0, 240);
    }
    throw new Error(detail);
  }
  return (await resp.json()) as T;
}

export function safeExternalUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function buildManualDorkLinks(
  entity: Entity
): Array<{ label: string; url: string }> {
  const q = encodeURIComponent(`"${entity.value}"`);
  const bare = encodeURIComponent(entity.value);
  const links: Array<{ label: string; url: string }> = [];

  if (entity.entity_type === 'domain') {
    links.push(
      {
        label: 'Google site:',
        url: `https://www.google.com/search?q=${encodeURIComponent(`site:${entity.value}`)}`,
      },
      {
        label: 'crt.sh certs',
        url: `https://crt.sh/?q=${bare}`,
      },
      {
        label: 'Wayback Archive',
        url: `https://web.archive.org/web/*/${bare}`,
      }
    );
  } else if (entity.entity_type === 'username' || entity.entity_type === 'person_alias') {
    links.push(
      {
        label: 'Google exact',
        url: `https://www.google.com/search?q=${q}`,
      },
      {
        label: 'GitHub users',
        url: `https://github.com/search?q=${bare}&type=users`,
      },
      {
        label: 'DuckDuckGo',
        url: `https://duckduckgo.com/?q=${q}`,
      }
    );
  } else if (entity.entity_type === 'email') {
    links.push(
      {
        label: 'Google exact',
        url: `https://www.google.com/search?q=${q}`,
      },
      {
        label: 'DuckDuckGo',
        url: `https://duckduckgo.com/?q=${q}`,
      }
    );
  } else if (entity.entity_type === 'phone') {
    links.push(
      {
        label: 'Google exact',
        url: `https://www.google.com/search?q=${q}`,
      },
      {
        label: 'DuckDuckGo',
        url: `https://duckduckgo.com/?q=${q}`,
      }
    );
  } else {
    links.push(
      {
        label: 'Google exact',
        url: `https://www.google.com/search?q=${q}`,
      },
      {
        label: 'DuckDuckGo',
        url: `https://duckduckgo.com/?q=${q}`,
      }
    );
  }

  return links.filter((item) => safeExternalUrl(item.url) !== null);
}

export async function getHealth(): Promise<HealthResponse> {
  if (isTauri()) {
    return tauriInvoke<HealthResponse>('cmd_health');
  }
  return fetchJson<HealthResponse>('/api/health');
}

export async function getDoctor(): Promise<DoctorCheck[]> {
  if (isTauri()) {
    const res = await tauriInvoke<{ checks?: DoctorCheck[] } | DoctorCheck[]>(
      'cmd_doctor'
    );
    return Array.isArray(res) ? res : (res.checks ?? []);
  }
  const res = await fetchJson<{ checks: DoctorCheck[] }>('/api/doctor');
  return res.checks ?? [];
}

export async function listScans(): Promise<ScanSummary[]> {
  if (isTauri()) {
    const res = await tauriInvoke<{ scans?: ScanSummary[] } | ScanSummary[]>(
      'cmd_list_scans'
    );
    return Array.isArray(res) ? res : (res.scans ?? []);
  }
  const res = await fetchJson<{ scans: ScanSummary[] }>('/api/scans');
  return res.scans ?? [];
}

export async function getScan(scanId: string): Promise<ScanDetail> {
  if (isTauri()) {
    return tauriInvoke<ScanDetail>('cmd_get_scan', { scanId, scan_id: scanId });
  }
  return fetchJson<ScanDetail>(`/api/scans/${encodeURIComponent(scanId)}`);
}

export async function startScan(
  payload: StartScanRequest
): Promise<StartScanResponse> {
  if (isTauri()) {
    return tauriInvoke<StartScanResponse>('cmd_start_scan', { payload });
  }
  return fetchJson<StartScanResponse>('/api/scan', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function triageEntity(
  entityId: string,
  state: TriageState
): Promise<TriageResponse> {
  if (isTauri()) {
    return tauriInvoke<TriageResponse>('cmd_triage_entity', {
      entityId,
      entity_id: entityId,
      state,
    });
  }
  return fetchJson<TriageResponse>(
    `/api/entities/${encodeURIComponent(entityId)}/triage`,
    {
      method: 'PATCH',
      body: JSON.stringify({ state }),
    }
  );
}

export async function uploadFile(
  filename: string,
  contentBase64: string
): Promise<UploadResponse> {
  if (isTauri()) {
    return tauriInvoke<UploadResponse>('cmd_upload_file', {
      filename,
      contentBase64,
      content_base64: contentBase64,
    });
  }
  return fetchJson<UploadResponse>('/api/upload', {
    method: 'POST',
    body: JSON.stringify({
      filename,
      content_base64: contentBase64,
    }),
  });
}

export async function exportScan(
  scanId: string,
  fmt: ExportFormat
): Promise<string> {
  if (isTauri()) {
    return tauriInvoke<string>('cmd_export_scan', {
      scanId,
      scan_id: scanId,
      fmt,
      format: fmt,
    });
  }
  const resp = await fetch(
    `/api/export/${encodeURIComponent(scanId)}/${encodeURIComponent(fmt)}`
  );
  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    throw new Error(errText.trim() || `Export HTTP ${resp.status}`);
  }
  return resp.text();
}

export async function runOllamaSummary(
  scanId: string,
  model = 'qwen2.5:1.5b'
): Promise<OllamaSummaryResponse> {
  if (isTauri()) {
    return tauriInvoke<OllamaSummaryResponse>('cmd_ollama_summary', {
      scanId,
      scan_id: scanId,
      model,
    });
  }
  return fetchJson<OllamaSummaryResponse>(
    `/api/ollama-summary?model=${encodeURIComponent(model)}`,
    {
      method: 'POST',
      body: JSON.stringify({ scan_id: scanId }),
    }
  );
}

export function encodeFileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const commaIdx = result.indexOf(',');
      resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
    };
    reader.onerror = () => reject(new Error('Failed to read local file.'));
    reader.readAsDataURL(file);
  });
}

export function triggerTextDownload(
  content: string,
  filename: string,
  fmt: ExportFormat
): void {
  const mimeMap: Record<ExportFormat, string> = {
    json: 'application/json;charset=utf-8',
    csv: 'text/csv;charset=utf-8',
    html: 'text/html;charset=utf-8',
    md: 'text/markdown;charset=utf-8',
    gexf: 'application/xml;charset=utf-8',
    graphml: 'application/xml;charset=utf-8',
    cypher: 'text/plain;charset=utf-8',
  };
  const blob = new Blob([content], { type: mimeMap[fmt] });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = 'noopener noreferrer';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
