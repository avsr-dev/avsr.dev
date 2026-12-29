// Reading aids for posts. Everything here is optional: without it a post is
// still plain HTML. Colouring uses the CSS Custom Highlight API, so the markup
// inside <pre> is never touched.

const prose = document.querySelector(".prose");
const side = document.querySelector(".post-side");

function make(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

/* Contents: open beside the text, folded above it on narrow screens. */

const toc = document.querySelector(".toc");
const wide = matchMedia("(min-width: 901px)");
const syncToc = () => {
  toc.open = wide.matches;
};
wide.addEventListener("change", syncToc);
syncToc();

const headings = [...prose.querySelectorAll("h2[id]")];
const passed = new Set();

// The root reaches far above the viewport, so a heading counts as read once it
// has crossed the upper third, even when a jump skips over it.
const spy = new IntersectionObserver(
  (entries) => {
    for (const { target, isIntersecting } of entries) {
      if (isIntersecting) passed.add(target);
      else passed.delete(target);
    }
    const current = headings.filter((h) => passed.has(h)).pop();
    for (const link of toc.querySelectorAll("a")) {
      if (current && link.hash === "#" + current.id) link.setAttribute("aria-current", "true");
      else link.removeAttribute("aria-current");
    }
  },
  { rootMargin: "999999px 0px -70% 0px" },
);
headings.forEach((h) => spy.observe(h));

/* Copy buttons, only where there is something worth pasting. */

for (const pre of prose.querySelectorAll("pre[data-lang]")) {
  if (!/^(py|yara|c)$/.test(pre.dataset.lang)) continue;
  const button = make("button", { type: "button", textContent: "Copy" });
  let timer;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(pre.textContent);
      button.textContent = "Copied";
    } catch {
      // Clipboard access refused: leave the block selected for a manual copy.
      getSelection().selectAllChildren(pre);
      button.textContent = "Selected";
    }
    clearTimeout(timer);
    timer = setTimeout(() => (button.textContent = "Copy"), 1600);
  });
  const box = make("div", { className: "code" });
  pre.replaceWith(box);
  box.append(pre, button);
}

/* Highlights */

if ("highlights" in CSS) {
  const range = (node, start, end) => {
    const r = new Range();
    r.setStart(node, start);
    r.setEnd(node, end);
    return r;
  };

  // Strings and comments. Strings come first so a "#" inside one stays a string.
  const SYNTAX = {
    asm: /(?<comment>;.*)/g,
    c: /(?<string>L?"(?:\\.|[^"\\\n])*")|(?<comment>\/\/.*)/g,
    py: /(?<string>"""[^]*?"""|f?"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(?<comment>#.*)/g,
    yara: /(?<string>"(?:\\.|[^"\\\n])*"|(?<== )\/(?:\\.|[^/\\\n])+\/\w*)|(?<comment>\/\/.*)/g,
  };
  const strings = new Highlight();
  const comments = new Highlight();
  for (const pre of prose.querySelectorAll("pre[data-lang]")) {
    const text = pre.querySelector("code").firstChild;
    const pattern = SYNTAX[pre.dataset.lang];
    if (!pattern) continue;
    for (const m of text.data.matchAll(pattern)) {
      (m.groups.string ? strings : comments).add(range(text, m.index, m.index + m[0].length));
    }
  }
  CSS.highlights.set("code-string", strings);
  CSS.highlights.set("code-comment", comments);

  // Click an identifier to select every occurrence, as in IDA. Constants match
  // by value: 0x91AFCA54, 0x91afca54 and 091AFCA54h are the same thing.
  const WORD = /[\w$]+/g;
  const keyOf = (word) => {
    const hex = /^0x([0-9a-f]+)$/i.exec(word) || /^([0-9][0-9a-f]*)h$/i.exec(word);
    return hex ? "0x" + (hex[1].toLowerCase().replace(/^0+/, "") || "0") : word;
  };

  const index = new Map();
  const walker = document.createTreeWalker(prose, NodeFilter.SHOW_TEXT, (node) =>
    node.parentElement.closest("code") ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP,
  );
  while (walker.nextNode()) {
    const node = walker.currentNode;
    for (const m of node.data.matchAll(WORD)) {
      const key = keyOf(m[0]);
      if (!index.has(key)) index.set(key, []);
      index.get(key).push(range(node, m.index, m.index + m[0].length));
    }
  }

  const all = new Highlight();
  const one = new Highlight();
  all.priority = 1;
  one.priority = 2;
  CSS.highlights.set("ident", all);
  CSS.highlights.set("ident-current", one);

  const hint = make("p", {
    className: "ident-hint",
    textContent: "Click any name or constant in the code to find it across the post.",
  });
  const name = make("code");
  const count = make("p");
  const action = (textContent, onclick) => make("button", { type: "button", textContent, onclick });
  const steps = [action("Previous", () => step(-1)), action("Next", () => step(1))];
  const panel = make("div", { className: "ident", hidden: true }, name, count, make("div", {}, ...steps, action("Clear", clear)));
  count.setAttribute("role", "status");
  side.append(hint, panel);

  let hits = [];
  let at = 0;

  function show() {
    one.clear();
    one.add(hits[at]);
    count.textContent = hits.length > 1 ? `${at + 1} of ${hits.length}` : "Only here";
  }

  function select(key, hit) {
    hits = index.get(key);
    at = hits.indexOf(hit);
    all.clear();
    hits.forEach((r) => all.add(r));
    name.textContent = hit.toString();
    steps.forEach((b) => (b.hidden = hits.length < 2));
    hint.hidden = true;
    panel.hidden = false;
    show();
  }

  function clear() {
    if (panel.hidden) return;
    all.clear();
    one.clear();
    panel.hidden = true;
    hint.hidden = false;
  }

  function step(by) {
    at = (at + by + hits.length) % hits.length;
    show();
    const pre = hits[at].startContainer.parentElement.closest("pre");
    if (pre) {
      const box = hits[at].getBoundingClientRect();
      const frame = pre.getBoundingClientRect();
      if (box.left < frame.left || box.right > frame.right) pre.scrollLeft += box.left - frame.left - 40;
    }
    const { top, height } = hits[at].getBoundingClientRect();
    if (top < 60 || top + height > innerHeight - 160) scrollBy({ top: top - innerHeight / 3 });
  }

  prose.addEventListener("click", (event) => {
    const code = event.target.closest("code");
    if (!code || event.target.closest("a, button") || !getSelection().isCollapsed) return;
    // Hit-test the click against the words of this element.
    for (const [key, ranges] of index) {
      const hit = ranges.find(
        (r) =>
          code.contains(r.startContainer) &&
          Array.from(r.getClientRects()).some(
            (b) =>
              event.clientX >= b.left && event.clientX <= b.right && event.clientY >= b.top && event.clientY <= b.bottom,
          ),
      );
      if (hit) return select(key, hit);
    }
  });

  addEventListener("keydown", (event) => {
    if (event.key === "Escape") clear();
  });
}
