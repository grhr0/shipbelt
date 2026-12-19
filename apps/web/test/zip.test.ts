import { strToU8, zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { extractZipEntry, NotZipError, readZipEntries } from "../src/lib/zip";
import { cleanPath, commonRoot, isUnsafePath } from "../src/lib/paths";

const text = (bytes: Uint8Array | null) => (bytes ? new TextDecoder().decode(bytes) : null);

/** Overwrite one field of an entry's central directory record. */
function patchCentral(zip: Uint8Array, name: string, offset: number, value: number, width: 2 | 4 = 4): void {
  const view = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  for (let p = 0; p + 46 < zip.length; p++) {
    if (view.getUint32(p, true) !== 0x02014b50) continue;
    const length = view.getUint16(p + 28, true);
    if (new TextDecoder().decode(zip.subarray(p + 46, p + 46 + length)) !== name) continue;
    if (width === 4) view.setUint32(p + offset, value, true);
    else view.setUint16(p + offset, value, true);
    return;
  }
  throw new Error(`no entry ${name}`);
}

describe("readZipEntries / extractZipEntry", () => {
  it("lists entries with declared sizes and unpacks deflated and stored files", () => {
    const zip = zipSync({
      "app/src/main.ts": strToU8("console.log('hi');\n".repeat(50)),
      "app/README.md": [strToU8("# app\n"), { level: 0 }],
    });
    const entries = readZipEntries(zip);
    expect(entries.map((e) => e.name).sort()).toEqual(["app/README.md", "app/src/main.ts"]);
    const main = entries.find((e) => e.name === "app/src/main.ts")!;
    expect(main.method).toBe(8);
    expect(main.size).toBe(19 * 50);
    expect(text(extractZipEntry(zip, main))).toBe("console.log('hi');\n".repeat(50));
    const readme = entries.find((e) => e.name === "app/README.md")!;
    expect(readme.method).toBe(0);
    expect(text(extractZipEntry(zip, readme))).toBe("# app\n");
  });

  it("refuses an entry that unpacks to more than it declares (ZIP bomb)", () => {
    const zip = zipSync({ "bomb.txt": new Uint8Array(1024 * 1024).fill(97) });
    patchCentral(zip, "bomb.txt", 24, 100);
    const [entry] = readZipEntries(zip);
    expect(entry!.size).toBe(100);
    expect(extractZipEntry(zip, entry!)).toBeNull();
  });

  it("refuses an entry that unpacks to less than it declares", () => {
    const zip = zipSync({ "short.txt": strToU8("abc".repeat(100)) });
    patchCentral(zip, "short.txt", 24, 5000);
    const [entry] = readZipEntries(zip);
    expect(extractZipEntry(zip, entry!)).toBeNull();
  });

  it("skips encrypted entries and unknown compression methods", () => {
    const zip = zipSync({ "a.txt": strToU8("hello hello hello") });
    const [plain] = readZipEntries(zip);
    expect(extractZipEntry(zip, { ...plain!, flags: plain!.flags | 1 })).toBeNull();
    expect(extractZipEntry(zip, { ...plain!, method: 14 })).toBeNull();
  });

  it("rejects data that is not a ZIP", () => {
    expect(() => readZipEntries(strToU8("definitely not a zip archive"))).toThrow(NotZipError);
  });

  it("handles an empty archive", () => {
    expect(readZipEntries(zipSync({}))).toEqual([]);
  });
});

describe("paths", () => {
  it("finds a single shared top-level folder", () => {
    expect(commonRoot(["my-app-main/src/a.ts", "my-app-main/package.json"])).toBe("my-app-main/");
    expect(commonRoot(["src/a.ts", "package.json"])).toBe("");
    expect(commonRoot(["a/x.ts", "b/y.ts"])).toBe("");
    expect(commonRoot([])).toBe("");
  });

  it("normalizes separators and leading slashes", () => {
    expect(cleanPath("\\app\\src\\a.ts")).toBe("app/src/a.ts");
    expect(cleanPath("./src/a.ts")).toBe("src/a.ts");
    expect(cleanPath("/etc/x")).toBe("etc/x");
  });

  it("flags paths that climb out of the project", () => {
    expect(isUnsafePath("../secret")).toBe(true);
    expect(isUnsafePath("a/../../b")).toBe(true);
    expect(isUnsafePath("")).toBe(true);
    expect(isUnsafePath("src/..config.ts")).toBe(false);
  });
});
