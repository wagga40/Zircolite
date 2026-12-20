import { SearchError, type Token, tokenize } from './tokens';

export type Op = '=' | '>' | '>=' | '<' | '<=';

export type Node =
  | { kind: 'and' | 'or'; items: Node[]; start: number; end: number }
  | { kind: 'not'; item: Node; start: number; end: number }
  | {
      kind: 'term';
      /** null for a bare word or phrase, which searches every field. */
      field: string | null;
      /** A quoted field name always means a log field, never a shortcut. */
      fieldQuoted: boolean;
      op: Op;
      value: string;
      quoted: boolean;
      /** A * outside the quotes of a quoted value, matching anything there. */
      starBefore?: boolean;
      starAfter?: boolean;
      start: number;
      end: number;
    };

const MAX_DEPTH = 64;

let lastInput: string | null = null;
let lastTree: Node | null = null;

function freezeTree(tree: Node | null): Node | null {
  if (tree === null) return null;
  if (tree.kind === 'and' || tree.kind === 'or') {
    for (const item of tree.items) freezeTree(item);
    Object.freeze(tree.items);
  } else if (tree.kind === 'not') {
    freezeTree(tree.item);
  }
  return Object.freeze(tree);
}

export function parse(input: string): Node | null {
  if (input === lastInput) return lastTree;
  const tokens = tokenize(input);
  if (tokens.length === 0) {
    lastInput = input;
    lastTree = null;
    return null;
  }
  let pos = 0;
  let depth = 0;
  const nest = (token: Token) => {
    if (++depth > MAX_DEPTH) throw new SearchError('The search nests too deeply; remove some parentheses or negations', token.start, token.end);
  };
  const peek = (): Token | undefined => tokens[pos];
  const next = (): Token | undefined => tokens[pos++];
  const ends = (token: Token | undefined) => !token || token.kind === 'or' || token.kind === 'rparen' || token.kind === 'and';

  function orExpr(): Node {
    const items = [andExpr()];
    while (peek()?.kind === 'or') {
      const or = next() as Token;
      if (ends(peek())) throw new SearchError('OR needs a term on both sides', or.start, or.end);
      items.push(andExpr());
    }
    return items.length === 1 ? items[0] : { kind: 'or', items, start: items[0].start, end: items[items.length - 1].end };
  }

  function andExpr(): Node {
    const items = [unary()];
    for (;;) {
      const token = peek();
      if (!token || token.kind === 'or' || token.kind === 'rparen') break;
      if (token.kind === 'and') {
        next();
        if (ends(peek())) throw new SearchError('AND needs a term on both sides', token.start, token.end);
        continue;
      }
      items.push(unary());
    }
    return items.length === 1 ? items[0] : { kind: 'and', items, start: items[0].start, end: items[items.length - 1].end };
  }

  function unary(): Node {
    const token = peek();
    if (token?.kind === 'minus') {
      next();
      nest(token);
      const item = unary();
      depth--;
      return { kind: 'not', item, start: token.start, end: item.end };
    }
    return primary();
  }

  function primary(): Node {
    const token = next();
    if (!token) throw new SearchError('A term is missing at the end', input.length, input.length);
    if (token.kind === 'lparen') {
      const after = peek();
      if (after?.kind === 'rparen') throw new SearchError('These parentheses are empty', token.start, after.end);
      nest(token);
      const inner = orExpr();
      depth--;
      const close = next();
      if (close?.kind !== 'rparen') throw new SearchError('This parenthesis is never closed', token.start, token.end);
      return { ...inner, start: token.start, end: close.end };
    }
    if (token.kind === 'word' || token.kind === 'quoted') {
      if (peek()?.kind === 'colon') {
        const colon = next() as Token;
        let op: Op = '=';
        if (peek()?.kind === 'op') op = (next() as Token).text as Op;
        const value = next();
        if (!value || (value.kind !== 'word' && value.kind !== 'quoted')) {
          throw new SearchError(`A value is expected after "${token.text}:"`, token.start, colon.end);
        }
        return {
          kind: 'term', field: token.text, fieldQuoted: token.kind === 'quoted', op,
          value: value.text, quoted: value.kind === 'quoted', start: token.start, end: value.end,
          ...(value.starBefore ? { starBefore: true } : {}),
          ...(value.starAfter ? { starAfter: true } : {}),
        };
      }
      return { kind: 'term', field: null, fieldQuoted: false, op: '=', value: token.text, quoted: token.kind === 'quoted', start: token.start, end: token.end };
    }
    if (token.kind === 'colon') throw new SearchError('A field name is expected before ":"', token.start, token.end);
    if (token.kind === 'rparen') throw new SearchError('This parenthesis has no opening one', token.start, token.end);
    throw new SearchError(`"${token.text}" cannot start a term`, token.start, token.end);
  }

  const tree = orExpr();
  const extra = peek();
  if (extra) {
    throw new SearchError(extra.kind === 'rparen' ? 'This parenthesis has no opening one' : `Unexpected "${extra.text}"`, extra.start, extra.end);
  }
  const frozen = freezeTree(tree);
  lastInput = input;
  lastTree = frozen;
  return frozen;
}

/** Whether any term searches every field, which reads every column of every event. */
export function hasFullText(tree: Node | null): boolean {
  if (tree === null) return false;
  switch (tree.kind) {
    case 'and':
    case 'or':
      return tree.items.some(hasFullText);
    case 'not':
      return hasFullText(tree.item);
    case 'term':
      return tree.field === null;
  }
}
