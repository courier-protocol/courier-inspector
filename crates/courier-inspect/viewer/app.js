// Viewer of the Courier Inspector. The data comes from files that other devices filled:
// this script puts it into the page only as text nodes and text content.
'use strict';

const PAGE = 500;
const state = {
  filter: '', next: null, selected: null, lastT: null, t0: 0,
  sources: [], list: 0, loading: false, item: null,
};
const $ = (id) => document.getElementById(id);

// Creates an element. Strings among the children become text nodes.
function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs || {})) {
    if (name === 'onclick') node.addEventListener('click', value);
    else node.setAttribute(name, value);
  }
  for (const child of children) {
    if (child !== null && child !== undefined) node.append(child);
  }
  return node;
}

async function get(url, signal) {
  const response = await fetch(url, { signal });
  if (!response.ok) throw new Error('HTTP status ' + response.status);
  return response.json();
}

function showError(text) {
  $('error').textContent = text || '';
  $('error').hidden = !text;
}

function lost(error) {
  if (error.name === 'AbortError') return;
  showError('The viewer program does not answer (' + error.message +
    '). Start it again and open the new address.');
}

const seconds = (ms) => (ms / 1000).toFixed(3);
const address = (value) => (value === null || value === undefined ? '-' : String(value));

/* Header */

function termButton(label, term) {
  return el('button', {
    type: 'button', class: 'term', title: 'Add ' + term + ' to the filter',
    onclick: () => addTerm(term),
  }, label);
}

function itemButton(id, label) {
  return el('button', { type: 'button', class: 'link', onclick: () => select(id, true) }, label);
}

function facts(pairs) {
  const list = el('dl', {});
  for (const [name, value] of pairs) {
    if (value === null || value === undefined) continue;
    list.append(el('dt', {}, name), el('dd', {}, value));
  }
  return list;
}

async function loadSummary() {
  const data = await get('api/summary');
  const s = data.summary;
  state.t0 = s.t_first_ms;
  state.sources = data.sources;
  const clocks = data.sources.length ? data.sources[0].clock : 'none';
  $('facts').textContent = data.sources.map((x) => x.name).join(', ') + ' | ' + clocks +
    ' clock | ' + data.total + ' items';
  $('secret').hidden = s.keys === 0;
  if (s.problems.length) {
    $('problem-count').textContent = '(' + s.problems.length + ' problems)';
    $('problem-count').className = 'bad';
  }

  const sources = el('ul', {});
  for (const x of data.sources) {
    const notes = [x.closed ? 'closed' : 'not closed'];
    if (x.cut) notes.push('last line cut');
    if (x.truncated) notes.push('above the limits of the reader');
    if (x.bad_lines) notes.push(x.bad_lines + ' bad lines');
    if (x.keylog) notes.push('the server wrote a key log');
    sources.append(el('li', {}, x.index + '  ' + x.name + '  ' + x.role + ' ' + x.node + ', ' +
      x.records + ' records, ' + notes.join(', ')));
  }
  const servers = s.servers.map((x) => el('div', {}, termButton(x.name, 'server=' + x.name),
    ' consent ' + x.consent + ', ' + x.syncs + ' syncs, ' + x.failed + ' failed'));
  const devices = s.devices_with_keys.map((x) => el('div', {},
    termButton(x.kid_i, 'device=' + x.kid_i),
    ' ' + x.eids + ' EIDs, ' + x.addresses + ' addresses'));
  const problems = s.problems.length
    ? el('span', { class: 'row' }, ...s.problems.map((id) => itemButton(id, '#' + id)))
    : 'none';
  const m = s.messages;
  $('summary').replaceChildren(sources, facts([
    ['time', seconds(s.t_last_ms - s.t_first_ms) + ' s'],
    ['keys', s.keys + ' context sets'],
    ['servers', servers.length ? el('div', {}, ...servers) : 'none'],
    ['devices with keys', devices.length ? el('div', {}, ...devices) : 'none'],
    ['EIDs without keys', String(s.eids_without_keys)],
    ['connections', s.connections + ', ' + s.failed_attempts + ' failed attempts'],
    ['messages', m.up + ' from devices, ' + m.down + ' to devices; ' + m.decrypted +
      ' decrypted, ' + m.nokey + ' without key, ' + m.plain + ' not protected'],
    ['problems', problems],
  ]));
}

/* Filter */

const words = (text) => text.split(/\s+/).filter(Boolean);

function setFilter(text) {
  $('filter').value = text;
  applyFilter();
}

function addTerm(term) {
  const have = words($('filter').value);
  if (!have.includes(term)) have.push(term);
  setFilter(have.join(' '));
}

function toggleTerm(term) {
  const have = words($('filter').value);
  if (have.includes(term)) setFilter(have.filter((w) => w !== term).join(' '));
  else addTerm(term);
}

function applyFilter() {
  state.filter = words($('filter').value).join(' ');
  for (const button of document.querySelectorAll('[data-term]')) {
    const on = words(state.filter).includes(button.dataset.term);
    button.setAttribute('aria-pressed', String(on));
  }
  load(true).catch(lost);
}

/* Timeline */

function rowOf(id) {
  return $('rows').querySelector('tr[data-id="' + Number(id) + '"]');
}

function mark(flags) {
  if (flags.includes('error')) return ['ERR', 'bad', 'error'];
  if (flags.includes('nokey')) return ['key?', 'warn', 'no key'];
  if (flags.includes('incomplete')) return ['part', 'warn', 'incomplete'];
  if (flags.includes('cut')) return ['cut', 'warn', 'cut'];
  if (flags.includes('decrypted')) return ['dec', 'good', 'decrypted'];
  return ['', '', ''];
}

function row(item) {
  const [label, style, long] = mark(item.flags);
  const delta = state.lastT === null ? null : item.t_ms - state.lastT;
  state.lastT = item.t_ms;
  const conn = item.conn === null ? '-' : el('button', {
    type: 'button', class: 'term', tabindex: '-1', title: 'Add conn=' + item.conn + ' to the filter',
    onclick: (event) => { event.stopPropagation(); addTerm('conn=' + item.conn); },
  }, String(item.conn));
  const tr = el('tr', {
    'data-id': item.id, tabindex: '-1', 'aria-selected': String(item.id === state.selected),
    onclick: () => select(item.id, false),
  },
  el('td', { class: 'c-mark ' + style, title: long }, label),
  el('td', { class: 'c-id num muted' }, String(item.id)),
  el('td', { class: 'num' }, seconds(item.t_ms - state.t0)),
  el('td', { class: 'c-delta num ' + (delta >= 1000 ? 'warn' : 'muted') },
    delta === null ? '' : '+' + seconds(delta)),
  el('td', { class: 'c-src num muted' }, String(item.src)),
  el('td', { class: 'num' }, conn),
  el('td', { class: 'dir' }, address(item.dir)),
  el('td', { class: 'kind' }, item.kind),
  el('td', { class: 'c-len num muted' }, address(item.len)),
  el('td', { class: 'c-summary' }, item.summary));
  if (item.flags.includes('error')) tr.classList.add('error');
  return tr;
}

// Exactly one row is in the tab order: the selected one, else the first one.
function setTabStop() {
  for (const tr of $('rows').querySelectorAll('tr[tabindex="0"]')) tr.tabIndex = -1;
  const tr = rowOf(state.selected) || $('rows').firstElementChild;
  if (tr) tr.tabIndex = 0;
}

async function load(reset) {
  if (!reset && (state.loading || state.next === null)) return;
  // A new filter makes the answers for the old one useless.
  const list = reset ? ++state.list : state.list;
  state.loading = true;
  const query = new URLSearchParams({ filter: state.filter, limit: String(PAGE) });
  if (!reset) query.set('after', String(state.next));
  let data;
  try {
    data = await get('api/items?' + query);
  } finally {
    if (list === state.list) state.loading = false;
  }
  if (list !== state.list) return;
  showError(data.error);
  if (reset) {
    $('rows').replaceChildren();
    $('timeline').scrollTop = 0;
    state.lastT = null;
  }
  const part = document.createDocumentFragment();
  for (const item of data.rows) part.append(row(item));
  $('rows').append(part);
  state.next = data.next;
  setTabStop();
  $('count').textContent = data.matched + ' of ' + data.total + ' items';
  $('empty').textContent = data.error ? 'The filter has an error.' : 'No item matches the filter.';
  $('empty').hidden = data.matched !== 0;
  $('more').hidden = data.next === null;
  if (reset) {
    const tr = rowOf(state.selected);
    if (tr) tr.scrollIntoView({ block: 'center' });
  }
}

/* Detail */

function hexDump(hex) {
  const width = window.matchMedia('(max-width: 600px)').matches ? 8 : 16;
  if (hex.length <= 32) return el('code', { class: 'hex' }, hex.replace(/(..)(?=.)/g, '$1 '));
  const lines = [];
  for (let at = 0; at < hex.length; at += 2 * width) {
    const offset = (at / 2).toString(16).padStart(4, '0');
    lines.push(offset + '  ' + hex.slice(at, at + 2 * width).replace(/(..)(?=.)/g, '$1 '));
  }
  return el('pre', { class: 'hex' }, lines.join('\n'));
}

function tree(node, level) {
  const label = [el('span', { class: 'label' }, node.label)];
  if (node.value !== null) label.push(' ', el('span', { class: 'value' }, node.value));
  const bytes = node.hex === null ? null : hexDump(node.hex);
  if (!node.children.length) return el('div', { class: 'node leaf' }, ...label, ' ', bytes);
  const details = el('details', { class: 'node' }, el('summary', {}, ...label), bytes,
    ...node.children.map((child) => tree(child, level + 1)));
  details.open = level < 3;
  return details;
}

function showItem(item) {
  const source = state.sources[item.src];
  const term = (value, prefix) => (value === null ? null : termButton(value, prefix + value));
  const flags = item.flags.length ? item.flags.join(', ') : null;
  const links = item.links.length
    ? el('span', { class: 'row' },
      ...item.links.map((link) => itemButton(link.id, link.rel + ' #' + link.id)))
    : null;
  const heading = el('h2', { tabindex: '-1' }, '#' + item.id + ' ' + item.kind +
    (item.dir === null ? '' : item.dir === 'up' ? ' from the device' : ' to the device'));
  const parts = [
    heading,
    el('p', { class: item.flags.includes('error') ? 'what bad' : 'what' }, item.summary),
  ];
  if (!rowOf(item.id)) {
    parts.push(el('p', { class: 'muted' }, 'This item is not among the loaded rows.'));
  }
  parts.push(facts([
    ['time', seconds(item.t_ms - state.t0) + ' s'],
    ['source', (source ? source.name : String(item.src)) + ', line ' + item.line],
    ['connection', term(item.conn, 'conn=')],
    ['EID', term(item.eid, 'eid=')],
    ['server', term(item.server, 'server=')],
    ['device', term(item.device, 'device=')],
    ['msg-id', term(item.msg_id, 'msg=')],
    ['length', item.len === null ? null : item.len + ' bytes'],
    ['flags', flags],
    ['links', links],
  ]), el('div', { class: 'tree' }, tree(item.tree, 0)));
  $('detail').replaceChildren(...parts);
  document.querySelector('main').classList.add('has-item');
  $('detail').scrollTop = 0;
}

// Selects an item. `jump` also scrolls to its row and moves the focus to it or to the detail.
async function select(id, jump) {
  state.selected = id;
  for (const tr of $('rows').querySelectorAll('tr[aria-selected="true"]')) {
    tr.setAttribute('aria-selected', 'false');
  }
  const tr = rowOf(id);
  if (tr) tr.setAttribute('aria-selected', 'true');
  setTabStop();
  if (tr) {
    if (jump) tr.scrollIntoView({ block: 'center' });
    tr.focus({ preventScroll: true });
  }
  if (state.item) state.item.abort();
  state.item = new AbortController();
  try {
    showItem(await get('api/item?id=' + Number(id), state.item.signal));
    if (jump && !tr) $('detail').querySelector('h2').focus();
  } catch (error) {
    lost(error);
  }
}

/* Keyboard and start */

async function move(key) {
  let rows = $('rows').children;
  if (!rows.length) return;
  let at = Array.prototype.indexOf.call(rows, rowOf(state.selected));
  const page = Math.max(1, Math.floor($('timeline').clientHeight / rows[0].offsetHeight) - 1);
  const steps = { ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page };
  let to;
  if (key === 'Home') to = 0;
  else if (key === 'End') to = rows.length - 1;
  else to = at < 0 ? 0 : at + steps[key];
  if (to >= rows.length && state.next !== null) {
    await load(false);
    rows = $('rows').children;
  }
  const tr = rows[Math.max(0, Math.min(to, rows.length - 1))];
  select(Number(tr.dataset.id), false);
  tr.scrollIntoView({ block: 'nearest' });
}

const MOVES = ['ArrowDown', 'ArrowUp', 'PageDown', 'PageUp', 'Home', 'End'];

document.addEventListener('keydown', (event) => {
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  const at = document.activeElement;
  const inFilter = at === $('filter');
  const inTimeline = at === document.body || $('timeline').contains(at);
  if (event.key === '/' && !inFilter) {
    event.preventDefault();
    $('filter').focus();
    $('filter').select();
  } else if (event.key === 'Escape' && (inFilter || $('detail').contains(at))) {
    const tr = rowOf(state.selected) || $('rows').firstElementChild;
    if (tr) tr.focus();
  } else if (inTimeline && MOVES.includes(event.key)) {
    event.preventDefault();
    move(event.key).catch(lost);
  } else if (inTimeline && event.key === 'Enter' && at.tagName === 'TR') {
    event.preventDefault();
    select(Number(at.dataset.id), false).then(() => {
      const heading = $('detail').querySelector('h2');
      if (heading) heading.focus();
    });
  }
});

$('filter-form').addEventListener('submit', (event) => {
  event.preventDefault();
  applyFilter();
});
for (const button of document.querySelectorAll('[data-term]')) {
  button.addEventListener('click', () => toggleTerm(button.dataset.term));
}
$('clear').addEventListener('click', () => setFilter(''));
$('more').addEventListener('click', () => load(false).catch(lost));
$('timeline').addEventListener('scroll', () => {
  const box = $('timeline');
  if (box.scrollTop + box.clientHeight > box.scrollHeight - 200) load(false).catch(lost);
});

loadSummary().then(() => load(true)).catch(lost);
