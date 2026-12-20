export const SQL_HISTORY_LIMIT = 15;

/** The console's text and session history, kept across views so that leaving the SQL view does not lose them. */
export const sqlDraft = $state({
  text: 'SELECT r.title, count(DISTINCT h._zl_uid) AS events\nFROM hits h JOIN rules r USING (rule_idx)\nGROUP BY r.title\nORDER BY events DESC\nLIMIT 20',
  history: [] as string[],
});

/** Record an executed SQL query at the front of session history, deduplicated and capped at 15 entries. */
export function recordSqlHistory(sql: string): void {
  const trimmed = sql.trim();
  if (!trimmed) return;
  sqlDraft.history = [trimmed, ...sqlDraft.history.filter((entry) => entry !== trimmed)].slice(0, SQL_HISTORY_LIMIT);
}
