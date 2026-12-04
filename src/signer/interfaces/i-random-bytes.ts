export interface IRandomBytes {
    /**
     * Draws fresh bytes from a cryptographically secure source; called as a plain function, so a method is bound to its object first.
     * @param length How many bytes to draw.
     * @returns A new array of exactly that many bytes, which the caller may keep.
     */
    (length: number): Uint8Array;
}
