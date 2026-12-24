function tipitiAbortOnWrite(path) {
  const marker = `tipiti-${Math.random()}`;
  addEventListener("error", (event) => event.error?.message === marker && event.preventDefault());
  const keys = path.split(".");
  const key = keys.pop();
  const owner = keys.reduce((object, name) => object?.[name], window);
  if (owner === null || typeof owner !== "object") return;
  delete owner[key];
  Object.defineProperty(owner, key, {
    set() {
      throw new ReferenceError(marker);
    },
  });
}
