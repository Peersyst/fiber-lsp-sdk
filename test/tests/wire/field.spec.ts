import type { WireField } from "../../../src/wire";
import {
    decodeBoolean,
    decodeEnum,
    decodeMapped,
    decodeNonEmptyString,
    decodeNull,
    decodeOrAbsent,
    decodeOrNull,
    decodeString,
    decodeUnsignedInteger,
    encodeMapped,
    malformedWireField,
    readArray,
    readObject,
    readPair,
    readTagged,
    requireObject,
} from "../../../src/wire";
import { refusal } from "../../utils/refusal";

function field(value: unknown, path = "root"): WireField {
    return { value, path };
}

describe("malformedWireField", () => {
    it("refuses with the field's path and the reason", () => {
        const error = refusal(() => malformedWireField(field(1, "a.b[2]"), "must be bytes"));
        expect(error.path).toBe("a.b[2]");
        expect(error.reason).toBe("must be bytes");
        expect(error.message).toBe("a.b[2] must be bytes");
    });
});

describe("requireObject", () => {
    it("returns a plain object as is", () => {
        const value = { a: 1 };
        expect(requireObject(field(value))).toBe(value);
    });

    it.each([null, [], "x", 1, true, undefined])("refuses %p", (value) => {
        expect(refusal(() => requireObject(field(value))).message).toBe("root must be an object");
    });
});

describe("readObject", () => {
    it("reads each member as a field with a dotted path", () => {
        const at = readObject<{ a: number; b: string }>(field({ a: 1 }));
        expect(at("a")).toEqual({ value: 1, path: "root.a" });
        expect(at("b")).toEqual({ value: undefined, path: "root.b" });
    });

    it("refuses what is not an object before any member is read", () => {
        expect(refusal(() => readObject(field([]))).path).toBe("root");
    });
});

describe("readTagged", () => {
    type ContentWire = { type: "Commitment"; transaction: string } | { type: "Revocation"; output: string; output_data: string };
    const VARIANTS = ["Commitment", "Revocation"] as const;

    it("reads the tag and the variant's other members as fields with dotted paths", () => {
        const tagged = readTagged<ContentWire>(field({ type: "Revocation", output: "0x00" }), VARIANTS);
        expect(tagged.tag).toBe("Revocation");
        if (tagged.tag !== "Revocation") throw new Error("the tag did not narrow");
        expect(tagged.at("output")).toEqual({ value: "0x00", path: "root.output" });
        expect(tagged.at("output_data")).toEqual({ value: undefined, path: "root.output_data" });
        // @ts-expect-error a member of the other variant is not spellable once the tag narrows
        expect(tagged.at("transaction").path).toBe("root.transaction");
        // @ts-expect-error the tag itself is not read twice
        expect(tagged.at("type").value).toBe("Revocation");
    });

    it("reads a variant with no other member, the form of a bare outcome", () => {
        const RESULTS = ["Applied", "AlreadyApplied"] as const;
        expect(readTagged<{ type: (typeof RESULTS)[number] }>(field({ type: "AlreadyApplied" }), RESULTS).tag).toBe("AlreadyApplied");
    });

    it("accepts only the variants it is given, even of the same union", () => {
        expect(readTagged<ContentWire>(field({ type: "Commitment" }), ["Commitment"]).tag).toBe("Commitment");
        expect(refusal(() => readTagged<ContentWire>(field({ type: "Revocation" }), ["Commitment"])).message).toBe(
            "root.type must be one of Commitment",
        );
    });

    it.each([undefined, null, 1, "", "revocation", "Other", ["Revocation"], { type: "Revocation" }])(
        "refuses the tag %p, naming the set and not the value",
        (tag) => {
            expect(refusal(() => readTagged<ContentWire>(field({ type: tag }), VARIANTS)).message).toBe(
                "root.type must be one of Commitment, Revocation",
            );
        },
    );

    it("refuses a missing tag", () => {
        expect(refusal(() => readTagged<ContentWire>(field({ output: "0x00" }), VARIANTS)).message).toBe(
            "root.type must be one of Commitment, Revocation",
        );
    });

    it.each([null, [], "Revocation", 1, undefined])("refuses %p before the tag is read", (value) => {
        expect(refusal(() => readTagged<ContentWire>(field(value), VARIANTS)).message).toBe("root must be an object");
    });
});

describe("readArray", () => {
    it("reads each item as a field with an indexed path", () => {
        expect(readArray(field(["x", 2]))).toEqual([
            { value: "x", path: "root[0]" },
            { value: 2, path: "root[1]" },
        ]);
        expect(readArray(field([]))).toEqual([]);
    });

    it("holds the array to an exact length when one is given", () => {
        expect(readArray(field([1, 2]), 2)).toHaveLength(2);
        expect(refusal(() => readArray(field([1]), 2)).message).toBe("root must have exactly 2 items");
        expect(refusal(() => readArray(field([1, 2, 3]), 2)).message).toBe("root must have exactly 2 items");
        expect(refusal(() => readArray(field([]), 1)).message).toBe("root must have exactly 1 items");
    });

    it.each([{}, null, "ab", 2, undefined])("refuses %p", (value) => {
        expect(refusal(() => readArray(field(value))).message).toBe("root must be an array");
    });
});

describe("readPair", () => {
    it("reads exactly two items", () => {
        expect(readPair(field(["a", "b"]))).toEqual([
            { value: "a", path: "root[0]" },
            { value: "b", path: "root[1]" },
        ]);
        expect(refusal(() => readPair(field(["a"]))).message).toBe("root must have exactly 2 items");
        expect(refusal(() => readPair(field(["a", "b", "c"]))).message).toBe("root must have exactly 2 items");
    });
});

describe("decodeBoolean", () => {
    it("reads both booleans", () => {
        expect(decodeBoolean(field(true))).toBe(true);
        expect(decodeBoolean(field(false))).toBe(false);
    });

    it.each(["true", 1, 0, null, undefined, {}])("refuses %p", (value) => {
        expect(refusal(() => decodeBoolean(field(value))).message).toBe("root must be a boolean");
    });
});

describe("decodeString", () => {
    it("reads any string, empty included", () => {
        expect(decodeString(field(""))).toBe("");
        expect(decodeString(field("x"))).toBe("x");
    });

    it.each([1, null, undefined, ["x"]])("refuses %p", (value) => {
        expect(refusal(() => decodeString(field(value))).message).toBe("root must be a string");
    });
});

describe("decodeNonEmptyString", () => {
    it("reads a string with at least one character", () => {
        expect(decodeNonEmptyString(field("x"))).toBe("x");
    });

    it.each(["", 1, null, undefined])("refuses %p", (value) => {
        expect(refusal(() => decodeNonEmptyString(field(value))).message).toBe("root must be a non-empty string");
    });
});

describe("decodeEnum", () => {
    const VALUES = ["offered", "received"] as const;

    it("reads a member of the set", () => {
        expect(decodeEnum(field("received"), VALUES)).toBe("received");
    });

    it.each(["Offered", "sent", "", 1, null, undefined, ["offered"]])("refuses %p, naming the set and not the value", (value) => {
        expect(refusal(() => decodeEnum(field(value), VALUES)).message).toBe("root must be one of offered, received");
    });
});

describe("decodeMapped", () => {
    const SPELLINGS = { ckb_hash: "ckb-hash", sha256: "sha256" } as const;

    it("reads a wire spelling and returns the SDK's", () => {
        expect(decodeMapped(field("ckb_hash"), SPELLINGS)).toBe("ckb-hash");
        expect(decodeMapped(field("sha256"), SPELLINGS)).toBe("sha256");
    });

    it.each(["ckb-hash", "CKB_HASH", "constructor", "toString", "__proto__", "hasOwnProperty", 1, undefined])("refuses %p", (value) => {
        expect(refusal(() => decodeMapped(field(value), SPELLINGS)).message).toBe("root must be one of ckb_hash, sha256");
    });
});

describe("encodeMapped", () => {
    const SPELLINGS = { ckb_hash: "ckb-hash", sha256: "sha256" } as const;

    it("writes an SDK spelling as the wire's", () => {
        expect(encodeMapped("hashAlgorithm", "ckb-hash", SPELLINGS)).toBe("ckb_hash");
        expect(encodeMapped("hashAlgorithm", "sha256", SPELLINGS)).toBe("sha256");
    });

    it("is the inverse of decodeMapped for every spelling", () => {
        for (const wire of Object.keys(SPELLINGS)) {
            expect(encodeMapped("hashAlgorithm", decodeMapped(field(wire), SPELLINGS), SPELLINGS)).toBe(wire);
        }
    });

    it.each(["ckb_hash", "CKB-HASH", "ckb-hash ", "constructor", "toString", "__proto__", "", 1, null, undefined, ["sha256"]])(
        "refuses %p, naming the value and listing the SDK's spellings",
        (value) => {
            expect(() => encodeMapped("hashAlgorithm", value, SPELLINGS)).toThrow(
                new TypeError("hashAlgorithm must be one of ckb-hash, sha256"),
            );
        },
    );
});

describe("decodeUnsignedInteger", () => {
    it("reads an integer within the bound", () => {
        expect(decodeUnsignedInteger(field(0), 5)).toBe(0);
        expect(decodeUnsignedInteger(field(5), 5)).toBe(5);
        expect(decodeUnsignedInteger(field(Number.MAX_SAFE_INTEGER), Number.MAX_SAFE_INTEGER)).toBe(Number.MAX_SAFE_INTEGER);
    });

    it.each([6, -1, 1.5, "1", NaN, Infinity, null, undefined, 2 ** 53])("refuses %p", (value) => {
        expect(refusal(() => decodeUnsignedInteger(field(value), 5)).message).toBe("root must be an integer between 0 and 5");
    });
});

describe("decodeNull", () => {
    it("reads an explicit null", () => {
        expect(decodeNull(field(null))).toBeUndefined();
    });

    it.each([undefined, 0, "", "null", {}, [], false])("refuses %p", (value) => {
        expect(refusal(() => decodeNull(field(value))).message).toBe("root must be null");
    });
});

describe("decodeOrNull", () => {
    it("reads an explicit null as no value, without calling the reader", () => {
        const read = jest.fn(decodeString);
        expect(decodeOrNull(field(null), read)).toBeNull();
        expect(read).not.toHaveBeenCalled();
    });

    it("reads anything else with the reader", () => {
        expect(decodeOrNull(field("x"), decodeString)).toBe("x");
    });

    it.each([undefined, 1, ""])("hands %p to the reader, so an absent field is refused as the value would be", (value) => {
        const read = (at: WireField): string => decodeNonEmptyString(at);
        expect(refusal(() => decodeOrNull(field(value), read)).message).toBe("root must be a non-empty string");
    });
});

describe("decodeOrAbsent", () => {
    it("reads an absent member as no value, without calling the reader", () => {
        const read = jest.fn(decodeString);
        expect(decodeOrAbsent(field(undefined), read)).toBeNull();
        expect(read).not.toHaveBeenCalled();
    });

    it("reads anything else with the reader", () => {
        expect(decodeOrAbsent(field("x"), decodeString)).toBe("x");
    });

    it.each([null, 1, ""])("hands %p to the reader, so an explicit null is refused as the value would be", (value) => {
        const read = (at: WireField): string => decodeNonEmptyString(at);
        expect(refusal(() => decodeOrAbsent(field(value), read)).message).toBe("root must be a non-empty string");
    });
});
