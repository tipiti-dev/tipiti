function tipitiNoWindowOpen(needle) {
  const expression = /^\/.+\/$/.test(needle ?? "") ? new RegExp(needle.slice(1, -1)) : null;
  const matches = (text) => (expression ? expression.test(text) : text.includes(needle ?? ""));
  window.open = new Proxy(window.open, {
    apply: (target, self, args) => (matches(String(args[0] ?? "")) ? null : Reflect.apply(target, self, args)),
  });
}
