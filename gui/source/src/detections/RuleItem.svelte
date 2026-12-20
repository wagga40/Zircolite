<script lang="ts">
  import { onDestroy } from 'svelte';
  import { tacticName } from '../attack/catalog';
  import type { Db } from '../engine/db';
  import { levelInk } from '../engine/levels';
  import type { Schema } from '../engine/schema';
  import { appendRaw, quoteValue } from '../search/edit';
  import { view } from '../state/view.svelte';
  import { copyText } from '../ui/clipboard';
  import { formatCount } from '../ui/format';
  import Alerts from './Alerts.svelte';
  import { levelLabel, type RuleGroup } from './rules';

  let { db, schema, group, expanded, ontoggle }: { db: Db; schema: Schema; group: RuleGroup; expanded: boolean; ontoggle: () => void } = $props();

  const first = $derived(group.variants[0]);
  const term = $derived(`rulekey:${quoteValue(group.key)}`);
  let copied = $state(false);
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;

  onDestroy(() => clearTimeout(copiedTimer));

  async function copyRuleId(): Promise<void> {
    if (await copyText(first.id || group.key)) {
      copied = true;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => { copied = false; }, 1500);
    }
  }
</script>

<li class="rule">
  <button type="button" class="row" aria-expanded={expanded} data-key={group.key} data-events={group.events} aria-label={`${levelLabel(group.rank)}: ${group.title}, ${formatCount(group.events)} ${group.events === 1 ? 'event' : 'events'}`} onclick={ontoggle}>
    <span class="level"><span class="chev" aria-hidden="true">{expanded ? '▾' : '▸'}</span><i style:background={levelInk(group.rank)}></i><span class="word">{levelLabel(group.rank)}</span></span>
    <span class="title-wrap">
      <span class="title" title={group.title}>{group.title}</span>
      {#if group.correlation}<span class="corr">Correlation</span>{/if}
    </span>
    <span class="tactics">{group.tactics.map(tacticName).join(', ')}</span>
    <span class="variants">{group.variants.length > 1 ? `${group.variants.length} variants` : ''}</span>
    <span class="n">{formatCount(group.events)}</span>
  </button>
  {#if expanded}
    <div class="details">
      <dl>
        {#if first.description}<dt>Description</dt><dd>{first.description}</dd>{/if}
        {#if first.falsepositives.length}<dt>False positives</dt><dd>{first.falsepositives.join('; ')}</dd>{/if}
        {#if group.techniques.length}
          <dt>Techniques</dt>
          <dd class="techs">
            {#each group.techniques as tech (tech)}
              <button type="button" class="tech-pill" title={`Filter Explore for ${tech}`} onclick={() => { view.q = appendRaw(view.q, `technique:${tech}`); view.route = 'explore'; }}>{tech}</button>
            {/each}
          </dd>
        {/if}
        {#if first.tags.length}<dt>Tags</dt><dd class="mono">{first.tags.join(', ')}</dd>{/if}
        <dt>Rule id</dt><dd class="mono">{first.id || 'none'}</dd>
      </dl>
      <table class="variants-table">
        <caption>Ruleset entries</caption>
        <thead><tr><th scope="col">Title</th><th scope="col">Level</th><th scope="col">Sigma file</th><th scope="col" class="num">Events</th></tr></thead>
        <tbody>
          {#each group.variants as variant (variant.rule_idx)}
            <tr><td>{variant.title}</td><td>{variant.level}</td><td class="mono">{variant.sigmafile || 'none'}</td><td class="num">{formatCount(variant.events)}</td></tr>
          {/each}
        </tbody>
      </table>
      <div class="actions">
        <button type="button" onclick={() => { view.q = appendRaw(view.q, term); view.route = 'explore'; }}>Show events</button>
        <button type="button" onclick={() => (view.q = appendRaw(view.q, term))}>Add to search</button>
        <button type="button" onclick={() => (view.q = appendRaw(view.q, `-${term}`))}>Exclude rule</button>
        <button type="button" onclick={() => { view.q = appendRaw(view.q, term); view.route = 'timeline'; }}>Show in Timeline</button>
        <button type="button" title={first.id ? 'Copy rule ID' : 'Rule has no UUID; copies rule key'} onclick={copyRuleId}>{copied ? 'Copied' : 'Copy ID'}</button>
      </div>
      {#if group.correlation}
        <Alerts {db} {schema} ruleIdx={group.variants.filter((v) => v.result_type === 'correlation').map((v) => v.rule_idx)} />
      {/if}
    </div>
  {/if}
</li>

<style>
  .rule { border-bottom: 1px solid var(--rule); }
  .row { display: grid; grid-template-columns: 128px minmax(0, 1fr) minmax(0, max-content) 72px 64px; gap: 12px; align-items: center; width: 100%; min-height: 36px; padding: 4px 16px; text-align: left; background: none; border: 0; cursor: pointer; color: var(--ink); }
  .row:hover { background: color-mix(in srgb, var(--signal) 6%, transparent); }
  .level { display: inline-flex; align-items: center; gap: 6px; font-size: var(--t-13); }
  .chev { display: inline-block; width: 10px; color: var(--ink-2); font-size: var(--t-12); flex: none; }
  .level i { width: 8px; height: 8px; border-radius: 1px; flex: none; }
  .title-wrap { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .title { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .corr { flex: none; padding: 1px 6px; border: 1px solid color-mix(in srgb, var(--signal) 45%, var(--rule)); border-radius: var(--radius); font-size: var(--t-12); line-height: 1.3; color: var(--signal); }
  .tactics, .variants { font-size: var(--t-12); color: var(--ink-2); white-space: nowrap; }
  .n { font: 400 var(--t-13) / 1 var(--mono); text-align: right; }
  .details { padding: 8px 16px 16px 156px; }
  dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 4px 16px; margin: 0 0 12px; }
  dt { color: var(--ink-2); font-size: var(--t-13); }
  dd { margin: 0; overflow-wrap: anywhere; }
  .techs { display: flex; flex-wrap: wrap; gap: 4px; }
  .tech-pill { min-height: 22px; padding: 1px 7px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); font: 400 var(--t-12) / 1.3 var(--mono); color: var(--signal); cursor: pointer; }
  .tech-pill:hover { border-color: var(--signal); background: color-mix(in srgb, var(--signal) 8%, transparent); }
  .mono { font: 400 var(--t-13) / 1.45 var(--mono); }
  table { border-collapse: collapse; width: 100%; font-size: var(--t-13); margin-bottom: 12px; }
  caption { text-align: left; color: var(--ink-2); padding-bottom: 4px; }
  th, td { text-align: left; padding: 2px 8px 2px 0; border-bottom: 1px solid color-mix(in srgb, var(--rule) 60%, transparent); }
  .num { text-align: right; }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; }
  .actions button { min-height: 28px; background: none; border: 1px solid var(--rule); border-radius: var(--radius); padding: 3px 10px; cursor: pointer; color: var(--ink); }
  .actions button:hover { border-color: var(--signal); }
  @media (max-width: 720px) {
    .row { grid-template-columns: 30px minmax(0, 1fr) 64px; }
    .tactics, .variants, .word { display: none; }
    .title { white-space: normal; overflow-wrap: anywhere; }
    .details { padding-left: 16px; }
  }
</style>
