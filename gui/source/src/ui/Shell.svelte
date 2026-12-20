<script lang="ts">
  import { tick } from 'svelte';
  import Attack from '../attack/Attack.svelte';
  import Detections from '../detections/Detections.svelte';
  import type { Db } from '../engine/db';
  import type { Manifest } from '../engine/manifest';
  import type { Schema } from '../engine/schema';
  import { textIndexFile } from '../engine/textIndex.svelte';
  import Entities from '../entities/Entities.svelte';
  import DetailDrawer from '../explore/DetailDrawer.svelte';
  import Explore from '../explore/Explore.svelte';
  import Overview from '../overview/Overview.svelte';
  import Processes from '../processes/Processes.svelte';
  import { QueryState } from '../state/query.svelte';
  import { run } from '../state/run.svelte';
  import { view } from '../state/view.svelte';
  import Sql from '../sql/Sql.svelte';
  import Stacking from '../stacking/Stacking.svelte';
  import Logons from '../logons/Logons.svelte';
  import Timeline from '../timeline/Timeline.svelte';
  import BusyBar from './BusyBar.svelte';
  import { typing } from './keys';
  import { pageTopLayer } from './layers';
  import NavRail, { ROUTE_LABELS } from './NavRail.svelte';
  import TopBar from './TopBar.svelte';
  import { closeFields, ui } from './ui.svelte';

  let { db, schema, manifest, detected }: { db: Db; schema: Schema; manifest: Manifest; detected: number | null } = $props();

  const query = $derived(new QueryState(schema, manifest.totals.events, textIndexFile(manifest) !== undefined));
  let mainWrap = $state<HTMLElement>();
  // Keep "Zircolite — ready" on initial boot so smoke/e2e readiness checks stay green; update on route changes thereafter.
  let seenRoute: string | null = null;

  // A new question is not a stopped one.
  $effect(() => {
    void query.where;
    run.stopped = false;
  });

  // Update document.title and restore focus to the new view's heading when the opener unmounted.
  $effect(() => {
    const route = view.route;
    if (seenRoute === null) {
      seenRoute = route;
      return;
    }
    if (seenRoute === route) return;
    seenRoute = route;
    document.title = `Zircolite — ${ROUTE_LABELS[route]}`;
    void tick().then(() => {
      const at = document.activeElement;
      if (!at || at === document.body || !at.isConnected) {
        const heading = mainWrap?.querySelector<HTMLElement>('main h1[tabindex="-1"]');
        heading?.focus({ preventScroll: true });
      }
    });
  });

  function skipToMain(event: MouseEvent): void {
    event.preventDefault();
    const target = mainWrap?.querySelector<HTMLElement>('main h1[tabindex="-1"]') ?? mainWrap?.querySelector<HTMLElement>('main');
    if (target) {
      if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
      target.focus();
    }
  }

  function onkeydown(event: KeyboardEvent): void {
    if (event.metaKey || event.ctrlKey || event.altKey || typing(event)) return;
    if (event.key === '/') {
      event.preventDefault();
      document.getElementById('search-input')?.focus();
    } else if (event.key === '?') {
      ui.help = !ui.help;
    } else if (event.key === 'Escape' && !event.defaultPrevented) {
      const layer = pageTopLayer();
      if (layer === 'help') {
        ui.help = false;
      } else if (layer === 'fields') {
        void closeFields();
      } else {
        return;
      }
      event.preventDefault();
    }
  }
</script>

<svelte:window {onkeydown} />
<div class="shell">
  <a href="#main-content" class="skip-link" onclick={skipToMain}>Skip to main content</a>
  <TopBar {db} {schema} {manifest} {detected} {query} />
  <div class="frame">
    <NavRail matchedRules={manifest.totals.rules_matched} />
    <div id="main-content" class="main" class:drawer={view.uid !== null} bind:this={mainWrap}>
      <BusyBar {db} drawerOpen={view.uid !== null} />
      {#if view.route === 'overview'}
        <Overview {db} {schema} {manifest} {query} />
      {:else if view.route === 'detections'}
        <Detections {db} {schema} {manifest} {query} />
      {:else if view.route === 'timeline'}
        <Timeline {db} {schema} {manifest} {query} />
      {:else if view.route === 'attack'}
        <Attack {db} {schema} {manifest} {query} />
      {:else if view.route === 'entities'}
        <Entities {db} {schema} {manifest} {query} />
      {:else if view.route === 'stacking'}
        <Stacking {db} {schema} {manifest} {query} />
      {:else if view.route === 'logons'}
        <Logons {db} {schema} {manifest} {query} />
      {:else if view.route === 'processes'}
        <Processes {db} {schema} {manifest} {query} />
      {:else if view.route === 'sql'}
        <Sql {db} {schema} {manifest} {query} />
      {:else}
        <Explore {db} {schema} {manifest} {detected} {query} />
      {/if}
      <DetailDrawer {db} {schema} {manifest} />
    </div>
  </div>
</div>

<style>
  .shell { display: grid; grid-template-rows: auto minmax(0, 1fr); height: 100vh; }
  .frame { display: grid; grid-template-columns: minmax(120px, max-content) minmax(0, 1fr); min-height: 0; }
  .main { position: relative; display: grid; min-height: 0; min-width: 0; }
  /* Wide enough to read both: the drawer stands beside the view instead of over it. It is --drawer-w wide here, so the view keeps the rest. */
  @media (min-width: 1400px) {
    .main.drawer { padding-right: var(--drawer-w); }
  }
  @media (max-width: 720px) {
    .frame { grid-template-columns: minmax(0, 1fr); grid-template-rows: auto minmax(0, 1fr); }
  }
</style>
