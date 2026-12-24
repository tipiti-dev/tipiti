function tipitiNoFetch(needle) {
  if (!needle) return;
  const conditions = needle.split(/\s+/).map((part) => {
    const [, key, text] = /^(url|method):(.*)$/.exec(part) ?? [null, "url", part];
    const expression = /^\/.+\/$/.test(text) ? new RegExp(text.slice(1, -1)) : null;
    return { key, matches: (value) => (expression ? expression.test(value) : value.includes(text)) };
  });
  window.fetch = new Proxy(window.fetch, {
    apply(target, self, args) {
      const request = args[0] instanceof Request ? args[0] : null;
      const facts = { url: request?.url ?? String(args[0]), method: args[1]?.method ?? request?.method ?? "GET" };
      if (conditions.every(({ key, matches }) => matches(facts[key]))) return Promise.resolve(new Response(""));
      return Reflect.apply(target, self, args);
    },
  });
}
