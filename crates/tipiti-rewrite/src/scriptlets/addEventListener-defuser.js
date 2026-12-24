function tipitiNoListener(type, needle) {
  if (!type && !needle) return;
  const matcher = (text) => {
    const expression = /^\/.+\/$/.test(text ?? "") ? new RegExp(text.slice(1, -1)) : null;
    return (value) => (expression ? expression.test(value) : value.includes(text ?? ""));
  };
  const [isType, isHandler] = [matcher(type), matcher(needle)];
  EventTarget.prototype.addEventListener = new Proxy(EventTarget.prototype.addEventListener, {
    apply(target, self, args) {
      if (isType(String(args[0])) && isHandler(String(args[1]))) return undefined;
      return Reflect.apply(target, self, args);
    },
  });
}
