function tipitiSetConstant(path, text) {
  const constants = {
    undefined: undefined,
    null: null,
    true: true,
    false: false,
    "''": "",
    emptyArr: [],
    emptyObj: {},
    noopFunc: () => {},
    trueFunc: () => true,
    falseFunc: () => false,
    noopPromiseResolve: () => Promise.resolve(new Response()),
  };
  // Other values are refused, so a rule cannot plant arbitrary content.
  const isNumber = /^-?\d{1,5}$/.test(text);
  if (!isNumber && !Object.hasOwn(constants, text)) return;
  const value = isNumber ? Number(text) : constants[text];
  const define = (owner, keys) => {
    const [key, ...rest] = keys;
    if (rest.length === 0) {
      const old = Object.getOwnPropertyDescriptor(owner, key);
      if (old && !old.configurable) return;
      Object.defineProperty(owner, key, { configurable: true, enumerable: true, get: () => value, set() {} });
      return;
    }
    let current = owner[key];
    if (current !== null && (typeof current === "object" || typeof current === "function")) {
      define(current, rest);
      return;
    }
    // The page has not created this object yet; wait for it.
    Object.defineProperty(owner, key, {
      configurable: true,
      enumerable: true,
      get: () => current,
      set(next) {
        current = next;
        if (next !== null && typeof next === "object") define(next, rest);
      },
    });
  };
  define(window, path.split("."));
}
