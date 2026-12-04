import { SdkError, runtimeRandomBytes } from "../../../../src/sdk";
import { refusalOf } from "../../../utils/refusal";
import { withRuntime } from "../../../utils/with-runtime";

const UNAVAILABLE = new SdkError("randomness_unavailable", "this runtime has no crypto.getRandomValues: pass randomBytes in the options");

describe("runtimeRandomBytes", () => {
    it("draws the bytes asked from the runtime's getRandomValues, called on its own crypto with a fresh array of that length", () => {
        const runtime = {
            getRandomValues: jest.fn(function (this: unknown, array: Uint8Array) {
                expect(this).toBe(runtime);
                array.fill(0xa5);
                return array;
            }),
        };
        const randomBytes = withRuntime({ crypto: runtime }, () => runtimeRandomBytes());
        // Called on its own: the source keeps working outside the run, as the SDK calls it.
        const bytes = randomBytes(32);
        expect(bytes).toEqual(new Uint8Array(32).fill(0xa5));
        expect(runtime.getRandomValues).toHaveBeenCalledTimes(1);
        expect(runtime.getRandomValues.mock.calls[0]?.[0]).toBe(bytes);
    });

    it("hands back the array it filled, whatever getRandomValues returns", () => {
        const randomBytes = withRuntime({ crypto: { getRandomValues: (array: Uint8Array) => void array.fill(7) } }, () =>
            runtimeRandomBytes(),
        );
        expect(randomBytes(3)).toEqual(Uint8Array.of(7, 7, 7));
    });

    it("reads getRandomValues once, at construction: a later swap is not followed", () => {
        const runtime = { getRandomValues: (array: Uint8Array) => array.fill(1) };
        const randomBytes = withRuntime({ crypto: runtime }, () => runtimeRandomBytes());
        runtime.getRandomValues = (array: Uint8Array) => array.fill(2);
        expect(randomBytes(1)).toEqual(Uint8Array.of(1));
    });

    it("draws from the runtime's own crypto by default", () => {
        const randomBytes = runtimeRandomBytes();
        expect(randomBytes(32)).toHaveLength(32);
        expect(randomBytes(32)).not.toEqual(randomBytes(32));
    });

    it.each<[string, unknown]>([
        ["no crypto", undefined],
        ["a null crypto", null],
        ["a crypto that is a string", "crypto"],
        ["a crypto without getRandomValues", {}],
        ["a getRandomValues that is not a function", { getRandomValues: "random" }],
    ])("refuses a runtime with %s as randomness_unavailable", (_, crypto) => {
        const thrown = withRuntime({ crypto }, () => refusalOf(SdkError, () => runtimeRandomBytes()));
        expect(thrown).toEqual(UNAVAILABLE);
        expect(thrown.code).toBe("randomness_unavailable");
    });
});
