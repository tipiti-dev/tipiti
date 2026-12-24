function tipitiRemoveAttribute(names, selector) {
  const list = (names ?? "").split(/\s*\|\s*/).filter(Boolean);
  if (list.length === 0) return;
  const target = selector || list.map((name) => `[${name}]`).join(",");
  const run = () => {
    for (const element of document.querySelectorAll(target)) {
      for (const name of list) if (element.hasAttribute(name)) element.removeAttribute(name);
    }
  };
  run();
  new MutationObserver(run).observe(document, { subtree: true, childList: true });
}
