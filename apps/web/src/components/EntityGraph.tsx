import { useEffect, useMemo, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent, WheelEvent as ReactWheelEvent } from 'react';
import { buildManualDorkLinks, safeExternalUrl } from '../api';
import type { Edge, Entity, EntityType, Observation, TriageState } from '../types';

interface EntityGraphProps {
  entities: Entity[];
  edges: Edge[];
  observations: Observation[];
  selectedEntityId: string | null;
  onSelectEntity: (entityId: string | null) => void;
  onTriage: (entityId: string, state: TriageState) => Promise<void>;
  triageBusyId: string | null;
}

interface Point {
  x: number;
  y: number;
}

const VIEW_W = 860;
const VIEW_H = 540;

const TYPE_COLOR: Record<EntityType, string> = {
  username: '#39FF14',
  person_alias: '#7CFF63',
  email: '#82B1FF',
  phone: '#00E5A0',
  domain: '#38BDF8',
  ip: '#22D3EE',
  full_name: '#F4F4F5',
  avatar_hash: '#FACC15',
  url: '#A1A1AA',
  document: '#FB923C',
  metadata_leak: '#F97316',
  breach_flag: '#FF4D4F',
  geo_place: '#C084FC',
};

const TYPE_LABEL: Record<EntityType, string> = {
  username: 'Username',
  person_alias: 'Alias',
  email: 'Email',
  phone: 'Phone',
  domain: 'Domain',
  ip: 'IP',
  full_name: 'Full Name',
  avatar_hash: 'Avatar Hash',
  url: 'URL',
  document: 'Document',
  metadata_leak: 'Metadata Leak',
  breach_flag: 'Breach Flag',
  geo_place: 'Place',
};

function computeInitialPositions(entities: Entity[]): Record<string, Point> {
  const positions: Record<string, Point> = {};
  const seeds = entities.filter((e) => e.depth === 0);
  const others = entities.filter((e) => e.depth > 0);
  const cx = VIEW_W / 2;
  const cy = VIEW_H / 2;

  seeds.forEach((entity, idx) => {
    if (seeds.length === 1) {
      positions[entity.id] = { x: cx, y: cy };
    } else {
      const angle = (idx / seeds.length) * Math.PI * 2 - Math.PI / 2;
      const radius = seeds.length <= 3 ? 78 : 96;
      positions[entity.id] = {
        x: cx + Math.cos(angle) * radius,
        y: cy + Math.sin(angle) * radius,
      };
    }
  });

  const depthGroups = new Map<number, Entity[]>();
  others.forEach((entity) => {
    const bucket = depthGroups.get(entity.depth) ?? [];
    bucket.push(entity);
    depthGroups.set(entity.depth, bucket);
  });

  Array.from(depthGroups.entries())
    .sort(([a], [b]) => a - b)
    .forEach(([depth, group]) => {
      const radius = Math.min(230, 145 + (depth - 1) * 62);
      group.forEach((entity, idx) => {
        const angle = (idx / Math.max(group.length, 1)) * Math.PI * 2 - Math.PI / 2 + depth * 0.35;
        positions[entity.id] = {
          x: cx + Math.cos(angle) * radius * 1.18,
          y: cy + Math.sin(angle) * radius * 0.9,
        };
      });
    });

  return positions;
}

function truncateLabel(value: string, max = 20): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

export function EntityGraph({
  entities,
  edges,
  observations,
  selectedEntityId,
  onSelectEntity,
  onTriage,
  triageBusyId,
}: EntityGraphProps) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [rejectedMode, setRejectedMode] = useState<'dim' | 'hide'>('dim');
  const [positions, setPositions] = useState<Record<string, Point>>({});
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState<Point>({ x: 0, y: 0 });
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const dragStateRef = useRef<{
    kind: 'node' | 'pan';
    id?: string;
    startClientX: number;
    startClientY: number;
    originX: number;
    originY: number;
    moved: boolean;
  } | null>(null);

  useEffect(() => {
    const initial = computeInitialPositions(entities);
    setPositions((prev) => {
      const next: Record<string, Point> = {};
      for (const e of entities) {
        next[e.id] = prev[e.id] ?? initial[e.id];
      }
      return next;
    });
  }, [entities]);

  const visibleEntities = useMemo(() => {
    if (rejectedMode === 'hide') {
      return entities.filter((e) => e.triage_state !== 'rejected');
    }
    return entities;
  }, [entities, rejectedMode]);

  const visibleIds = useMemo(
    () => new Set(visibleEntities.map((e) => e.id)),
    [visibleEntities]
  );

  const entityMap = useMemo(() => {
    const map = new Map<string, Entity>();
    for (const e of entities) map.set(e.id, e);
    return map;
  }, [entities]);

  const visibleEdges = useMemo(
    () =>
      edges.filter(
        (edge) => visibleIds.has(edge.source_id) && visibleIds.has(edge.target_id)
      ),
    [edges, visibleIds]
  );

  const presentTypes = useMemo(() => {
    const seen = new Set<EntityType>();
    for (const e of entities) seen.add(e.entity_type);
    return Array.from(seen);
  }, [entities]);

  const selectedEntity = selectedEntityId
    ? (entityMap.get(selectedEntityId) ?? null)
    : null;

  const selectedObservations = useMemo(() => {
    if (!selectedEntity) return [];
    return observations.filter(
      (o) =>
        o.input_entity_id === selectedEntity.id ||
        o.value.toLowerCase() === selectedEntity.value.toLowerCase()
    );
  }, [observations, selectedEntity]);

  const selectedDorks = useMemo(
    () => (selectedEntity ? buildManualDorkLinks(selectedEntity) : []),
    [selectedEntity]
  );

  const clientDeltaToSvg = (dx: number, dy: number): Point => {
    const svg = svgRef.current;
    if (!svg) return { x: dx, y: dy };
    const rect = svg.getBoundingClientRect();
    const scaleX = rect.width > 0 ? VIEW_W / rect.width : 1;
    const scaleY = rect.height > 0 ? VIEW_H / rect.height : 1;
    return {
      x: (dx * scaleX) / zoom,
      y: (dy * scaleY) / zoom,
    };
  };

  const handleNodePointerDown = (
    e: ReactPointerEvent<SVGGElement>,
    entity: Entity
  ) => {
    e.stopPropagation();
    const pt = positions[entity.id] ?? { x: VIEW_W / 2, y: VIEW_H / 2 };
    dragStateRef.current = {
      kind: 'node',
      id: entity.id,
      startClientX: e.clientX,
      startClientY: e.clientY,
      originX: pt.x,
      originY: pt.y,
      moved: false,
    };
    (e.currentTarget as SVGGElement).setPointerCapture(e.pointerId);
  };

  const handleSvgPointerDown = (e: ReactPointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    dragStateRef.current = {
      kind: 'pan',
      startClientX: e.clientX,
      startClientY: e.clientY,
      originX: pan.x,
      originY: pan.y,
      moved: false,
    };
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const handlePointerMove = (e: ReactPointerEvent<SVGElement>) => {
    const drag = dragStateRef.current;
    if (!drag) return;
    const rawDx = e.clientX - drag.startClientX;
    const rawDy = e.clientY - drag.startClientY;
    if (Math.hypot(rawDx, rawDy) > 3) {
      drag.moved = true;
    }
    const delta = clientDeltaToSvg(rawDx, rawDy);
    if (drag.kind === 'node' && drag.id) {
      const id = drag.id;
      setPositions((prev) => ({
        ...prev,
        [id]: { x: drag.originX + delta.x, y: drag.originY + delta.y },
      }));
    } else {
      setPan({ x: drag.originX + delta.x, y: drag.originY + delta.y });
    }
  };

  const handlePointerUp = () => {
    const drag = dragStateRef.current;
    dragStateRef.current = null;
    if (drag && drag.kind === 'node' && drag.id && !drag.moved) {
      onSelectEntity(drag.id);
    }
  };

  const handleWheel = (e: ReactWheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.12 : 0.9;
    setZoom((prev) => Math.max(0.45, Math.min(2.6, prev * factor)));
  };

  const handleResetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
    setPositions(computeInitialPositions(entities));
  };

  const rejectedCount = entities.filter((e) => e.triage_state === 'rejected').length;

  return (
    <div className="graph-layout">
      <div className="graph-stage-wrap">
        <div className="graph-toolbar">
          <div className="graph-toolbar-group">
            <button
              type="button"
              className={`chip-btn ${rejectedMode === 'dim' ? 'chip-btn--active' : ''}`}
              onClick={() => setRejectedMode('dim')}
            >
              Dim Rejected ({rejectedCount})
            </button>
            <button
              type="button"
              className={`chip-btn ${rejectedMode === 'hide' ? 'chip-btn--active' : ''}`}
              onClick={() => setRejectedMode('hide')}
            >
              Hide Rejected
            </button>
          </div>
          <div className="graph-toolbar-group">
            <button
              type="button"
              className="chip-btn"
              onClick={() => setZoom((z) => Math.max(0.45, z - 0.15))}
              aria-label="Zoom out"
            >
              −
            </button>
            <span className="graph-zoom-label">{Math.round(zoom * 100)}%</span>
            <button
              type="button"
              className="chip-btn"
              onClick={() => setZoom((z) => Math.min(2.6, z + 0.15))}
              aria-label="Zoom in"
            >
              +
            </button>
            <button type="button" className="chip-btn" onClick={handleResetView}>
              Reset
            </button>
          </div>
        </div>

        <div className="graph-canvas-shell">
          {entities.length === 0 ? (
            <div className="console-empty">
              <p className="console-empty-title">No entities in current scan.</p>
              <p className="console-empty-sub">
                Launch a scan or choose a previous scan in the Scanner tab to inspect its relationship graph.
              </p>
            </div>
          ) : (
            <svg
              ref={svgRef}
              className="graph-svg"
              viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
              role="img"
              aria-label="Interactive entity relationship graph"
              onPointerDown={handleSvgPointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
              onPointerCancel={handlePointerUp}
              onWheel={handleWheel}
            >
              <defs>
                <radialGradient id="prism-node-glow" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="rgba(57, 255, 20, 0.35)" />
                  <stop offset="100%" stopColor="rgba(57, 255, 20, 0)" />
                </radialGradient>
                <pattern
                  id="prism-grid"
                  width="36"
                  height="36"
                  patternUnits="userSpaceOnUse"
                >
                  <circle cx="1" cy="1" r="0.8" fill="rgba(255,255,255,0.08)" />
                </pattern>
              </defs>

              <rect x="0" y="0" width={VIEW_W} height={VIEW_H} fill="url(#prism-grid)" />

              <g
                transform={`translate(${VIEW_W / 2}, ${VIEW_H / 2}) scale(${zoom}) translate(${-VIEW_W / 2 + pan.x}, ${-VIEW_H / 2 + pan.y})`}
              >
                {visibleEdges.map((edge, idx) => {
                  const p1 = positions[edge.source_id];
                  const p2 = positions[edge.target_id];
                  if (!p1 || !p2) return null;
                  const src = entityMap.get(edge.source_id);
                  const dst = entityMap.get(edge.target_id);
                  const isRejectedEdge =
                    src?.triage_state === 'rejected' || dst?.triage_state === 'rejected';
                  const isConnectedToSelected =
                    selectedEntityId === edge.source_id ||
                    selectedEntityId === edge.target_id;
                  const midX = (p1.x + p2.x) / 2;
                  const midY = (p1.y + p2.y) / 2;
                  const strokeColor = isConnectedToSelected
                    ? '#39FF14'
                    : edge.relation === 'conflicts_with'
                      ? 'rgba(255, 77, 79, 0.55)'
                      : edge.verified
                        ? 'rgba(57, 255, 20, 0.5)'
                        : 'rgba(255, 255, 255, 0.22)';
                  return (
                    <g
                      key={`${edge.source_id}-${edge.target_id}-${edge.relation}-${idx}`}
                      opacity={isRejectedEdge ? 0.2 : 1}
                    >
                      <line
                        x1={p1.x}
                        y1={p1.y}
                        x2={p2.x}
                        y2={p2.y}
                        stroke={strokeColor}
                        strokeWidth={isConnectedToSelected ? 2 : edge.verified ? 1.6 : 1.1}
                        strokeDasharray={edge.verified ? undefined : '4 4'}
                      />
                      {(isConnectedToSelected || hoveredId === edge.source_id || hoveredId === edge.target_id) && (
                        <text
                          x={midX}
                          y={midY - 5}
                          textAnchor="middle"
                          className="graph-edge-label"
                        >
                          {edge.relation}
                        </text>
                      )}
                    </g>
                  );
                })}

                {visibleEntities.map((entity) => {
                  const pt = positions[entity.id] ?? { x: VIEW_W / 2, y: VIEW_H / 2 };
                  const color = TYPE_COLOR[entity.entity_type] ?? '#ffffff';
                  const isSelected = selectedEntityId === entity.id;
                  const isRejected = entity.triage_state === 'rejected';
                  const isPinned = entity.triage_state === 'pinned';
                  const isAccepted = entity.triage_state === 'accepted';
                  const radius = entity.depth === 0 ? 18 : isPinned ? 15 : 12;

                  return (
                    <g
                      key={entity.id}
                      transform={`translate(${pt.x}, ${pt.y})`}
                      className="graph-node"
                      opacity={isRejected ? 0.28 : 1}
                      onPointerDown={(e) => handleNodePointerDown(e, entity)}
                      onPointerEnter={() => setHoveredId(entity.id)}
                      onPointerLeave={() => setHoveredId((prev) => (prev === entity.id ? null : prev))}
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectEntity(entity.id);
                      }}
                    >
                      <title>
                        {`${TYPE_LABEL[entity.entity_type] ?? entity.entity_type}: ${entity.value} (${entity.triage_state})`}
                      </title>
                      {(isSelected || entity.depth === 0) && (
                        <circle r={radius + 13} fill="url(#prism-node-glow)" />
                      )}
                      {isSelected && (
                        <circle
                          r={radius + 5}
                          fill="none"
                          stroke="#39FF14"
                          strokeWidth="1.5"
                          strokeDasharray={isPinned ? undefined : '3 3'}
                        />
                      )}
                      <circle
                        r={radius}
                        fill="#0a0a0c"
                        stroke={isAccepted ? '#39FF14' : isPinned ? '#FACC15' : color}
                        strokeWidth={entity.depth === 0 ? 2.6 : 1.9}
                      />
                      <circle r={Math.max(4, radius * 0.36)} fill={color} />
                      {isPinned && (
                        <circle cx={radius - 2} cy={-radius + 2} r={4} fill="#FACC15" />
                      )}
                      {isAccepted && !isPinned && (
                        <circle cx={radius - 2} cy={-radius + 2} r={4} fill="#39FF14" />
                      )}
                      <text y={radius + 15} textAnchor="middle" className="graph-node-label">
                        {truncateLabel(entity.value, entity.depth === 0 ? 24 : 18)}
                      </text>
                      <text y={radius + 27} textAnchor="middle" className="graph-node-sub">
                        {entity.entity_type}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          )}
        </div>

        {presentTypes.length > 0 && (
          <div className="graph-legend" aria-label="Node type legend">
            {presentTypes.map((type) => (
              <span key={type} className="graph-legend-item">
                <span
                  className="graph-legend-dot"
                  style={{ backgroundColor: TYPE_COLOR[type] ?? '#ffffff' }}
                />
                {TYPE_LABEL[type] ?? type}
              </span>
            ))}
          </div>
        )}
      </div>

      <aside className="evidence-drawer" aria-label="Selected entity evidence drawer">
        {!selectedEntity ? (
          <div className="console-empty console-empty--compact">
            <p className="console-empty-title">Select a Node</p>
            <p className="console-empty-sub">
              Click any node in the graph to inspect linked evidence, persist triage decisions, or open manual passive search dorks.
            </p>
          </div>
        ) : (
          <>
            <div className="drawer-head">
              <div>
                <span
                  className="entity-type-tag"
                  style={{
                    borderColor: TYPE_COLOR[selectedEntity.entity_type] ?? '#ffffff',
                    color: TYPE_COLOR[selectedEntity.entity_type] ?? '#ffffff',
                  }}
                >
                  {selectedEntity.entity_type}
                </span>
                <h3 className="drawer-title">{selectedEntity.value}</h3>
                <p className="drawer-meta">
                  ID: <code>{selectedEntity.id}</code> · depth {selectedEntity.depth}
                </p>
              </div>
              <button
                type="button"
                className="icon-close-btn"
                onClick={() => onSelectEntity(null)}
                aria-label="Clear selected node"
              >
                ×
              </button>
            </div>

            <div className="drawer-section">
              <div className="section-label">
                Triage State:{' '}
                <strong className={`triage-word triage-word--${selectedEntity.triage_state}`}>
                  {selectedEntity.triage_state}
                </strong>
              </div>
              <div className="triage-actions">
                <button
                  type="button"
                  disabled={triageBusyId === selectedEntity.id}
                  className={`triage-btn triage-btn--accept ${selectedEntity.triage_state === 'accepted' ? 'is-active' : ''}`}
                  onClick={() => void onTriage(selectedEntity.id, 'accepted')}
                >
                  Accept
                </button>
                <button
                  type="button"
                  disabled={triageBusyId === selectedEntity.id}
                  className={`triage-btn triage-btn--reject ${selectedEntity.triage_state === 'rejected' ? 'is-active' : ''}`}
                  onClick={() => void onTriage(selectedEntity.id, 'rejected')}
                >
                  Reject
                </button>
                <button
                  type="button"
                  disabled={triageBusyId === selectedEntity.id}
                  className={`triage-btn triage-btn--pin ${selectedEntity.triage_state === 'pinned' ? 'is-active' : ''}`}
                  onClick={() => void onTriage(selectedEntity.id, 'pinned')}
                >
                  Pin
                </button>
              </div>
            </div>

            <div className="drawer-section">
              <div className="section-label">Manual Search Dorks</div>
              <div className="dork-links">
                {selectedDorks.map((link) => (
                  <a
                    key={link.label}
                    href={link.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="dork-link"
                  >
                    {link.label} ↗
                  </a>
                ))}
              </div>
            </div>

            <div className="drawer-section drawer-section--grow">
              <div className="section-label">
                Evidence ({selectedObservations.length})
              </div>
              {selectedObservations.length === 0 ? (
                <p className="muted-copy">No direct observations linked to this node yet.</p>
              ) : (
                <div className="drawer-obs-list">
                  {selectedObservations.map((obs) => {
                    const href = safeExternalUrl(obs.url ?? obs.evidence.final_url);
                    return (
                      <div key={obs.id} className="drawer-obs-card">
                        <div className="drawer-obs-top">
                          <span className={`verdict-badge verdict-badge--${obs.verdict}`}>
                            {obs.verdict}
                          </span>
                          <span className="mono-dim">{obs.source_tool}</span>
                          <span className="mono-dim">
                            {Math.round(obs.confidence_score * 100)}%
                          </span>
                        </div>
                        <p className="drawer-obs-reason">{obs.diagnostic_reason}</p>
                        {href && (
                          <a
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="safe-url-link"
                          >
                            {href} ↗
                          </a>
                        )}
                        {obs.evidence.raw_snippet && (
                          <pre className="snippet-box">{obs.evidence.raw_snippet}</pre>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </>
        )}
      </aside>
    </div>
  );
}
