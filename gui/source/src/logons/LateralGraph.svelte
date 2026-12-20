<script lang="ts">
  import { formatCount } from '../ui/format';
  import { lateralGraph, type GraphEdge, type GraphNode } from './graph';
  import type { LateralRow } from './logons';

  type EdgeKind = 'network' | 'rdp' | 'explicit';
  type Hover =
    | { type: 'edge'; index: number }
    | { type: 'node'; side: 'source' | 'target'; key: string };

  let { rows, open, pending, onnode }: {
    rows: LateralRow[];
    open: (row: LateralRow) => void;
    pending: boolean;
    onnode?: (label: string, side: 'source' | 'target') => void;
  } = $props();

  const KIND: Record<string, EdgeKind> = { '3 Network logon': 'network', '10 Remote Desktop logon': 'rdp', '4648 Explicit credentials': 'explicit' };
  const kindOf = (row: LateralRow): EdgeKind => KIND[row.kind] ?? 'network';

  let enabled = $state<Record<EdgeKind, boolean>>({ network: true, rdp: true, explicit: true });
  let hover = $state<Hover | null>(null);
  let tipPos = $state<{ x: number; y: number }>({ x: 0, y: 0 });
  let activeEdge = $state(0);
  let edgeEls: (SVGGElement | null)[] = [];
  let figureEl = $state<HTMLElement>();

  const visibleRows = $derived(rows.filter((row) => enabled[kindOf(row)]));
  const graph = $derived(lateralGraph(visibleRows));
  const hasKinds = $derived.by(() => {
    const out: Record<EdgeKind, boolean> = { network: false, rdp: false, explicit: false };
    for (const row of rows) out[kindOf(row)] = true;
    return out;
  });

  $effect(() => {
    if (activeEdge >= graph.edges.length) activeEdge = 0;
  });

  // Drawn at the width of its box, never scaled, so labels keep the size of the text around them; a narrow
  // screen scrolls it instead.
  const LABELS = 250;
  let box = $state(960);
  const width = $derived(Math.max(640, box));
  const LEFT = LABELS;
  const RIGHT = $derived(width - LABELS);

  const short = (label: string) => (label.length > 32 ? `${label.slice(0, 31)}…` : label);

  function path(edge: GraphEdge): string {
    const y1 = graph.sources[edge.from].y;
    const y2 = graph.targets[edge.to].y;
    const mid = (LEFT + RIGHT) / 2;
    return `M ${LEFT} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${RIGHT} ${y2}`;
  }

  function describe(row: LateralRow): string {
    const who = row.account_list ? `, as ${row.account_list}${row.accounts > 3 ? ` and ${formatCount(row.accounts - 3)} more` : ''}` : '';
    return `${row.source} to ${row.target}: ${row.kind}, ${formatCount(row.events)} events${who}`;
  }

  function edgeHighlighted(index: number, edge: GraphEdge): boolean {
    if (!hover) return false;
    if (hover.type === 'edge') return hover.index === index;
    return hover.side === 'source'
      ? graph.sources[edge.from].key === hover.key
      : graph.targets[edge.to].key === hover.key;
  }

  function nodeHighlighted(side: 'source' | 'target', node: GraphNode): boolean {
    if (!hover) return false;
    if (hover.type === 'node') {
      if (hover.side === side && hover.key === node.key) return true;
      return graph.edges.some((edge) => (
        hover?.type === 'node' &&
        hover.side === 'source'
          ? side === 'target' && graph.sources[edge.from].key === hover.key && graph.targets[edge.to].key === node.key
          : hover?.type === 'node' && side === 'source' && graph.targets[edge.to].key === hover.key && graph.sources[edge.from].key === node.key
      ));
    }
    const edge = graph.edges[hover.index];
    if (!edge) return false;
    return side === 'source' ? graph.sources[edge.from].key === node.key : graph.targets[edge.to].key === node.key;
  }

  const tooltipText = $derived.by(() => {
    const active = hover;
    if (!active) return null;
    if (active.type === 'edge') {
      const edge = graph.edges[active.index];
      return edge ? describe(edge.row) : null;
    }
    const list = active.side === 'source' ? graph.sources : graph.targets;
    const node = list.find((n) => n.key === active.key);
    return node ? `${node.label} (${active.side === 'source' ? 'from' : 'to'}): ${formatCount(node.events)} events` : null;
  });

  function moveTip(event: PointerEvent | MouseEvent): void {
    if (!figureEl) return;
    const rect = figureEl.getBoundingClientRect();
    const maxW = Math.max(0, rect.width - 280);
    tipPos = {
      x: Math.max(8, Math.min(maxW, event.clientX - rect.left + 12)),
      y: Math.max(8, event.clientY - rect.top + 12),
    };
  }

  function placeTipAt(x: number, y: number): void {
    const maxW = Math.max(0, box - 280);
    tipPos = { x: Math.max(8, Math.min(maxW, x)), y: Math.max(8, y) };
  }

  function toggleKind(kind: EdgeKind): void {
    hover = null;
    enabled = { ...enabled, [kind]: !enabled[kind] };
  }

  function onEdgeKey(event: KeyboardEvent, index: number, row: LateralRow): void {
    const count = graph.edges.length;
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      if (!pending) open(row);
      return;
    }
    let next = -1;
    if (event.key === 'ArrowDown' || event.key === 'ArrowRight') next = (index + 1) % count;
    else if (event.key === 'ArrowUp' || event.key === 'ArrowLeft') next = (index - 1 + count) % count;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = count - 1;
    if (next >= 0) {
      event.preventDefault();
      activeEdge = next;
      edgeEls[next]?.focus();
    }
  }

  function onNodeKey(event: KeyboardEvent, node: GraphNode, side: 'source' | 'target'): void {
    if (event.key !== 'Enter' && event.key !== ' ') return;
    event.preventDefault();
    if (!pending && onnode) onnode(node.label, side);
  }
</script>

{#if rows.length > 0}
  <figure class="graph" class:stale={pending} class:hovering={hover !== null} bind:this={figureEl}>
    {#if graph.edges.length > 0}
      <div class="scroll" bind:clientWidth={box}>
        <svg id="lateral-graph" viewBox={`0 0 ${width} ${graph.height}`} {width} height={graph.height} role="group"
          aria-label="Lateral movement: sources on the left, the hosts they reached on the right">
          {#each graph.edges as edge, i (i)}
            {@const lit = edgeHighlighted(i, edge)}
            <g bind:this={edgeEls[i]} class={`link ${kindOf(edge.row)}`} class:lit class:dim={hover !== null && !lit}
              role="button" tabindex={activeEdge === i ? 0 : -1} aria-label={`Show the events of ${describe(edge.row)}`}
              aria-disabled={pending} data-events={edge.row.events}
              onclick={() => !pending && open(edge.row)}
              onkeydown={(event) => onEdgeKey(event, i, edge.row)}
              onpointerenter={(event) => { hover = { type: 'edge', index: i }; moveTip(event); }}
              onpointermove={moveTip}
              onpointerleave={() => { if (hover?.type === 'edge' && hover.index === i) hover = null; }}
              onfocus={() => { activeEdge = i; hover = { type: 'edge', index: i }; placeTipAt((LEFT + RIGHT) / 2 - 120, Math.min(graph.sources[edge.from].y, graph.targets[edge.to].y)); }}
              onblur={() => { if (hover?.type === 'edge' && hover.index === i) hover = null; }}>
              <path class="hit" d={path(edge)} />
              <path class="line" d={path(edge)} stroke-width={edge.width} />
            </g>
          {/each}
          {#each graph.sources as node (node.key)}
            {@const lit = nodeHighlighted('source', node)}
            <g class="node" class:lit class:dim={hover !== null && !lit} role="button" tabindex="0"
              aria-label={`Filter lateral movement from ${node.label}, ${formatCount(node.events)} events`}
              onclick={() => !pending && onnode?.(node.label, 'source')}
              onkeydown={(event) => onNodeKey(event, node, 'source')}
              onpointerenter={(event) => { hover = { type: 'node', side: 'source', key: node.key }; moveTip(event); }}
              onpointermove={moveTip}
              onpointerleave={() => { if (hover?.type === 'node' && hover.side === 'source' && hover.key === node.key) hover = null; }}
              onfocus={() => { hover = { type: 'node', side: 'source', key: node.key }; placeTipAt(LEFT + 12, node.y); }}
              onblur={() => { if (hover?.type === 'node' && hover.side === 'source' && hover.key === node.key) hover = null; }}>
              <circle cx={LEFT} cy={node.y} r="4" />
              <text x={LEFT - 10} y={node.y} text-anchor="end" dominant-baseline="middle">{short(node.label)}</text>
            </g>
          {/each}
          {#each graph.targets as node (node.key)}
            {@const lit = nodeHighlighted('target', node)}
            <g class="node" class:lit class:dim={hover !== null && !lit} role="button" tabindex="0"
              aria-label={`Filter lateral movement to ${node.label}, ${formatCount(node.events)} events`}
              onclick={() => !pending && onnode?.(node.label, 'target')}
              onkeydown={(event) => onNodeKey(event, node, 'target')}
              onpointerenter={(event) => { hover = { type: 'node', side: 'target', key: node.key }; moveTip(event); }}
              onpointermove={moveTip}
              onpointerleave={() => { if (hover?.type === 'node' && hover.side === 'target' && hover.key === node.key) hover = null; }}
              onfocus={() => { hover = { type: 'node', side: 'target', key: node.key }; placeTipAt(RIGHT - 260, node.y); }}
              onblur={() => { if (hover?.type === 'node' && hover.side === 'target' && hover.key === node.key) hover = null; }}>
              <circle cx={RIGHT} cy={node.y} r="4" />
              <text x={RIGHT + 10} y={node.y} dominant-baseline="middle">{short(node.label)}</text>
            </g>
          {/each}
        </svg>
      </div>
    {:else}
      <p class="hidden-note">All link types are hidden. Enable a legend item below to draw links.</p>
    {/if}
    {#if tooltipText}
      <div class="tooltip" role="tooltip" style:left={`${tipPos.x}px`} style:top={`${tipPos.y}px`}>{tooltipText}</div>
    {/if}
    <figcaption>
      <button type="button" class="key network" class:off={!enabled.network} aria-pressed={enabled.network} disabled={!hasKinds.network && enabled.network} onclick={() => toggleKind('network')}>Network logon (3)</button>
      <button type="button" class="key rdp" class:off={!enabled.rdp} aria-pressed={enabled.rdp} disabled={!hasKinds.rdp && enabled.rdp} onclick={() => toggleKind('rdp')}>Remote Desktop logon (10)</button>
      <button type="button" class="key explicit" class:off={!enabled.explicit} aria-pressed={enabled.explicit} disabled={!hasKinds.explicit && enabled.explicit} onclick={() => toggleKind('explicit')}>Explicit credentials (4648)</button>
      <span>A link shows its events; a host filters the table. Use arrow keys between links. {#if graph.left > 0}The graph draws the first {formatCount(graph.edges.length)} links of the table below; {formatCount(graph.left)} more are listed there only.{/if}</span>
    </figcaption>
  </figure>
{/if}

<style>
  .graph { position: relative; margin: 8px 0 12px; }
  .scroll { overflow-x: auto; }
  svg { display: block; font: 400 var(--t-12) / 1 var(--mono); }
  .stale { opacity: 0.5; }
  .hidden-note { margin: 8px 0; color: var(--ink-2); font-size: var(--t-13); }
  .node { cursor: pointer; outline: none; transition: opacity var(--motion); }
  .node circle { fill: var(--paper); stroke: var(--ink-2); stroke-width: 1.5; }
  .node text { fill: var(--ink); }
  .node.lit circle { stroke: var(--signal); stroke-width: 2; }
  .node.lit text { font-weight: 600; }
  .node:focus-visible text { fill: var(--signal); font-weight: 600; }
  .node.dim { opacity: 0.35; }
  .link { cursor: pointer; outline: none; }
  .link[aria-disabled='true'] { cursor: default; }
  .hit { fill: none; stroke: transparent; stroke-width: 12; }
  .line { fill: none; stroke-opacity: 0.55; stroke-linecap: round; transition: stroke-opacity var(--motion); }
  .link.lit .line, .link:focus-visible .line { stroke-opacity: 1; }
  .link.dim .line { stroke-opacity: 0.12; }
  .link:focus-visible .hit { stroke: color-mix(in srgb, var(--signal) 25%, transparent); }
  .network .line { stroke: var(--signal); }
  .rdp .line { stroke: var(--sev-3); }
  .explicit .line { stroke: var(--sev-unknown); stroke-dasharray: 6 4; }
  .tooltip { position: absolute; z-index: 3; max-width: 270px; padding: 5px 8px; background: var(--panel); color: var(--ink); border: 1px solid var(--rule); border-radius: var(--radius); font: 400 var(--t-12) / 1.35 var(--mono); pointer-events: none; overflow-wrap: anywhere; }
  figcaption { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 12px; margin-top: 6px; color: var(--ink-2); font-size: var(--t-13); }
  .key { display: inline-flex; align-items: center; min-height: 24px; padding: 1px 6px; background: none; border: 1px solid transparent; border-radius: var(--radius); color: var(--ink); font: inherit; font-size: var(--t-13); cursor: pointer; }
  .key:hover:not(:disabled) { border-color: var(--rule); }
  .key.off { opacity: 0.45; text-decoration: line-through; }
  .key:disabled { opacity: 0.4; cursor: default; }
  .key::before { content: ''; display: inline-block; width: 22px; height: 0; margin-right: 6px; vertical-align: middle; border-top: 3px solid; }
  .key.network::before { border-color: var(--signal); }
  .key.rdp::before { border-color: var(--sev-3); }
  .key.explicit::before { border-top-style: dashed; border-color: var(--sev-unknown); }
  @media (prefers-reduced-motion: reduce) { .line, .node { transition: none; } }
</style>
