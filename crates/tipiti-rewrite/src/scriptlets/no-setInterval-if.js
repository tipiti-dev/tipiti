function tipitiNoInterval(needle, delay) {
  const expression = /^\/.+\/$/.test(needle ?? "") ? new RegExp(needle.slice(1, -1)) : null;
  const matches = (text) => (expression ? expression.test(text) : text.includes(needle ?? ""));
  window.setInterval = new Proxy(window.setInterval, {
    apply(target, self, args) {
      const sameDelay = !delay || String(args[1]) === delay;
      // Without any condition the rule would break every page, so it does nothing.
      if ((needle || delay) && sameDelay && matches(String(args[0]))) args[0] = () => {};
      return Reflect.apply(target, self, args);
    },
  });
}
