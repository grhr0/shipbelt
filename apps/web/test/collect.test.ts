import { describe, expect, it } from "vitest";
import { fromDropItems, fromFileList } from "../src/lib/collect";

/** A File as `<input webkitdirectory>` gives it: with the path inside the chosen folder. */
function picked(path: string, content: string | Uint8Array<ArrayBuffer> = "x"): File {
  const file = new File([content], path.split("/").pop()!);
  Object.defineProperty(file, "webkitRelativePath", { value: path });
  return file;
}

describe("fromFileList", () => {
  it("strips the chosen folder's name and skips dependencies, VCS data, binaries and big files", () => {
    const collected = fromFileList([
      picked("my-app/src/a.ts"),
      picked("my-app/package.json", "{}"),
      picked("my-app/node_modules/lib/index.js"),
      picked("my-app/.git/config"),
      picked("my-app/public/logo.png"),
      picked("my-app/package-lock.json"),
      picked("my-app/dist/huge.js", new Uint8Array(6 * 1024 * 1024)),
      picked("my-app/__MACOSX/._a.ts"),
    ]);
    expect(collected?.kind).toBe("files");
    if (collected?.kind !== "files") return;
    expect(collected.name).toBe("my-app");
    expect(collected.files.map((f) => f.path).sort()).toEqual(["package.json", "src/a.ts"]);
    // The big file is counted and named, so the downloaded reports can list it (web-1).
    expect(collected.notes).toEqual({ truncated: false, tooLarge: 1, skipped: [{ path: "dist/huge.js", why: "too-large" }] });
    expect(collected.fromFolder).toBe(true);
  });

  it("treats one chosen .zip file as an archive", () => {
    const zip = new File([new Uint8Array([0x50, 0x4b, 5, 6])], "export.zip", { type: "application/zip" });
    expect(fromFileList([zip])).toMatchObject({ kind: "zip", name: "export.zip" });
  });

  it("recognises other archive formats, which the browser can't unpack, instead of finding no files in them", async () => {
    for (const name of ["project.rar", "project.7z", "project.tar.gz", "project.tgz"]) {
      const file = new File(["x"], name);
      expect(fromFileList([file])).toEqual({ kind: "archive", name });
      expect(await fromDropItems([{ entry: null, file }], () => {})).toEqual({ kind: "archive", name });
    }
    // Inside a chosen folder an archive is just a file that gets skipped.
    expect(fromFileList([picked("my-app/backup.rar"), picked("my-app/src/a.ts")])?.kind).toBe("files");
  });

  it("returns null for an empty selection", () => {
    expect(fromFileList([])).toBeNull();
  });
});
