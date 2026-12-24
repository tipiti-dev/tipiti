function tipitiAbortOnRead(path) {
  const marker = `tipiti-${Math.random()}`;
  addEventListener("error", (event) => event.error?.message === marker && event.preventDefault());
  const trap = (owner, keys) => {
    const [key, ...rest] = keys;
    if (rest.length === 0) {
      const old = Object.getOwnPropertyDescriptor(owner, key);
      if (old && !old.configurable) return;
      Object.defineProperty(owner, key, {
        configurable: true,
        get() {
          throw new ReferenceError(marker);
        },
        set() {},
      });
      return;
    }
    let current = owner[key];
    if (current !== null && typeof current === "object") {
      trap(current, rest);
      return;
    }
    Object.defineProperty(owner, key, {
      configurable: true,
      get: () => current,
      set(next) {
        current = next;
        if (next !== null && typeof next === "object") trap(next, rest);
      },
    });
  };
  trap(window, path.split("."));
}
