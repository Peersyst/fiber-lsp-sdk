export type RuntimeGlobals = { fetch?: unknown; setTimeout?: unknown; clearTimeout?: unknown; crypto?: unknown };

// A global patched to `undefined` reads as missing until the run returns or throws.
export function withRuntime<Value>(patch: RuntimeGlobals, run: () => Value): Value {
    const keys = Object.keys(patch) as (keyof RuntimeGlobals)[];
    const original = keys.map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)] as const);
    // Defined rather than assigned: Node's `crypto` is a getter without a setter, which an assignment would leave as it is.
    for (const key of keys) Object.defineProperty(globalThis, key, { value: patch[key], configurable: true, writable: true });
    try {
        return run();
    } finally {
        for (const [key, descriptor] of original) {
            if (descriptor === undefined) delete (globalThis as RuntimeGlobals)[key];
            else Object.defineProperty(globalThis, key, descriptor);
        }
    }
}
