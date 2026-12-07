import type { IRandomBytes } from "../../../src/signer";

const COUNTER_BYTES = 4;

export class RandomBytesMock {
    readonly draws: Uint8Array[] = [];

    readonly randomBytes: IRandomBytes;

    private readonly scripted: Uint8Array[] = [];

    private counter: number;

    constructor(firstCounter = 1) {
        this.counter = firstCounter;
        this.randomBytes = (length: number): Uint8Array => {
            const drawn = this.scripted.shift() ?? this.count(length);
            if (drawn.length !== length) throw new Error(`a draw of ${length} bytes was asked, the next scripted one has ${drawn.length}`);
            this.draws.push(Uint8Array.from(drawn));
            return Uint8Array.from(drawn);
        };
    }

    // Draws handed out before the counter's, in order.
    script(...draws: Uint8Array[]): this {
        this.scripted.push(...draws);
        return this;
    }

    private count(length: number): Uint8Array {
        const bytes = new Uint8Array(length);
        new DataView(bytes.buffer).setUint32(length - COUNTER_BYTES, this.counter++);
        return bytes;
    }
}
