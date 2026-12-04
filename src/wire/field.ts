import { assertOneOf, isNonEmptyString, isPlainObject, isUnsignedInteger } from "../common";
import { WireError } from "./wire.error";
import type { WireField, WireFieldReader, WireTagged } from "./wire.types";

/**
 * Refuses a field, ending the decode wherever it is.
 * @param field Field that failed.
 * @param reason What the field had to be.
 */
export function malformedWireField(field: WireField, reason: string): never {
    throw new WireError(field.path, reason);
}

/**
 * Reads a field as a plain object, refusing anything else.
 * @param field Field to read.
 * @returns The object, still unknown member by member.
 */
export function requireObject(field: WireField): Record<string, unknown> {
    if (!isPlainObject(field.value)) malformedWireField(field, "must be an object");
    return field.value;
}

/**
 * Reads a field as an object whose members a wire type names, so a decoder cannot read a member the wire does not spell.
 * @param field Field to read.
 * @returns A reader of the object's members, each a field of its own.
 */
export function readObject<Wire extends object>(field: WireField): WireFieldReader<Wire> {
    const record = requireObject(field);
    return (name) => ({ value: record[name], path: `${field.path}.${name}` });
}

/**
 * Reads a field as one variant of a union fiber tags with `type`, serde's internally tagged form.
 * @param field Field to read.
 * @param variants Accepted tags.
 * @returns The tag, and a reader of the variant's other members.
 */
export function readTagged<Wire extends { type: string }>(field: WireField, variants: readonly Wire["type"][]): WireTagged<Wire> {
    const at: WireFieldReader<Record<string, unknown>> = readObject(field);
    return { tag: decodeEnum(at("type"), variants), at } as WireTagged<Wire>;
}

/**
 * Reads a field as an array, of an exact length when the wire fixes one.
 * @param field Field to read.
 * @param length Exact number of items, or `undefined` for any number.
 * @returns The items, each a field of its own.
 */
export function readArray(field: WireField, length?: number): WireField[] {
    if (!Array.isArray(field.value)) malformedWireField(field, "must be an array");
    const items: unknown[] = field.value;
    if (length !== undefined && items.length !== length) malformedWireField(field, `must have exactly ${length} items`);
    // Array.from visits holes, which map skips: no item goes unread.
    return Array.from(items, (value, index) => ({ value, path: `${field.path}[${index}]` }));
}

/**
 * Reads a field as an array of exactly two items.
 * @param field Field to read.
 * @returns The two items, each a field of its own.
 */
export function readPair(field: WireField): [WireField, WireField] {
    const [first, second] = readArray(field, 2);
    return [first as WireField, second as WireField];
}

/**
 * Reads a field as a JSON boolean.
 * @param field Field to read.
 * @returns The boolean.
 */
export function decodeBoolean(field: WireField): boolean {
    if (typeof field.value !== "boolean") malformedWireField(field, "must be a boolean");
    return field.value;
}

/**
 * Reads a field as a JSON string, empty included.
 * @param field Field to read.
 * @returns The string.
 */
export function decodeString(field: WireField): string {
    if (typeof field.value !== "string") malformedWireField(field, "must be a string");
    return field.value;
}

/**
 * Reads a field as a JSON string with at least one character.
 * @param field Field to read.
 * @returns The string.
 */
export function decodeNonEmptyString(field: WireField): string {
    if (!isNonEmptyString(field.value)) malformedWireField(field, "must be a non-empty string");
    return field.value;
}

/**
 * Reads a field as one of a closed set of string values.
 * @param field Field to read.
 * @param values Accepted values.
 * @returns The value, narrowed to the set.
 */
export function decodeEnum<Values extends readonly string[]>(field: WireField, values: Values): Values[number] {
    const accepted: readonly string[] = values;
    if (typeof field.value !== "string" || !accepted.includes(field.value)) {
        malformedWireField(field, `must be one of ${values.join(", ")}`);
    }
    return field.value;
}

/**
 * Reads a field as a key of a wire-to-SDK spelling map and returns the SDK spelling.
 * @param field Field to read.
 * @param spellings Wire spelling to SDK spelling.
 * @returns The SDK spelling.
 */
export function decodeMapped<Spellings extends Record<string, string>>(field: WireField, spellings: Spellings): Spellings[keyof Spellings] {
    const key = decodeEnum(field, Object.keys(spellings));
    return spellings[key] as Spellings[keyof Spellings];
}

/**
 * Writes an SDK spelling as the wire spelling a map pairs it with.
 * @param name Name for the error message.
 * @param value SDK spelling to write.
 * @param spellings Wire spelling to SDK spelling.
 * @returns The wire spelling.
 */
export function encodeMapped<Spellings extends Record<string, string>>(
    name: string,
    value: unknown,
    spellings: Spellings,
): keyof Spellings & string {
    assertOneOf(name, value, Object.values(spellings));
    return Object.keys(spellings).find((wire) => spellings[wire] === value) as keyof Spellings & string;
}

/**
 * Reads a field as a JSON number that is an integer within `[0, max]`.
 * @param field Field to read.
 * @param max Highest accepted value.
 * @returns The integer.
 */
export function decodeUnsignedInteger(field: WireField, max: number): number {
    if (!isUnsignedInteger(field.value, max)) malformedWireField(field, `must be an integer between 0 and ${max}`);
    return field.value;
}

/**
 * Reads a field as an explicit JSON `null`.
 * @param field Field to read.
 */
export function decodeNull(field: WireField): void {
    if (field.value !== null) malformedWireField(field, "must be null");
}

/**
 * Reads a field with a reader, or as an explicit `null`; absence is refused.
 * @param field Field to read.
 * @param read Reader of the value when it is not `null`.
 * @returns The value, or `null`.
 */
export function decodeOrNull<Value>(field: WireField, read: (field: WireField) => Value): Value | null {
    return field.value === null ? null : read(field);
}

/**
 * Reads a field with a reader, or as an absent member; an explicit `null` is refused, as the reader refuses it.
 * @param field Field to read.
 * @param read Reader of the value when it is present.
 * @returns The value, or `null` when the member is absent.
 */
export function decodeOrAbsent<Value>(field: WireField, read: (field: WireField) => Value): Value | null {
    return field.value === undefined ? null : read(field);
}
