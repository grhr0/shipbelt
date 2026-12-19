import { describe, expect, it } from "vitest";
import { withinBudget } from "../src/lib/budget";
import { fromDropItems, fromFileList } from "../src/lib/collect";
import { MAX_FILES } from "../src/lib/limits";
import type { ScanNotes } from "../src/lib/protocol";

// Final review of round 2: files that .shipbeltignore excludes don't use up the file limit.
const notes = (): ScanNotes => ({ truncated: false, tooLarge: 0, skipped: [], binary: 0, capped: false, zipSkipped: 0, unreadable: 0 });
const file = (path: string, content = "x") => ({ path, file: new File([content], path.split("/").pop()!) });

describe("withinBudget", () => {
  it("leaves out what .shipbeltignore excludes before applying MAX_FILES", async () => {
    const picked = [
      file(".shipbeltignore", "generated/\n"),
      ...Array.from({ length: MAX_FILES + 10 }, (_, i) => file(`generated/f${i}.ts`)),
      file("src/pay.ts"),
    ];
    const n = notes();
    const kept = await withinBudget(picked, n);
    expect(kept.map((f) => f.path)).toEqual([".shipbeltignore", "src/pay.ts"]);
    expect(n.truncated).toBe(false);
  });

  it("still cuts a project that is too big, and never drops an ignore file", async () => {
    const picked = [file(".shipbeltignore", ".shipbeltignore\n"), ...Array.from({ length: MAX_FILES + 1 }, (_, i) => file(`src/f${i}.ts`))];
    const n = notes();
    const kept = await withinBudget(picked, n);
    expect(kept).toHaveLength(MAX_FILES);
    expect(kept[0]!.path).toBe(".shipbeltignore");
    expect(n.truncated).toBe(true);
  });
});

describe("choosing a folder", () => {
  it("leaves the file limit to the scan worker, which reads .shipbeltignore first", () => {
    const list = Array.from({ length: MAX_FILES + 2 }, (_, i) => {
      const f = new File(["x"], `f${i}.ts`);
      Object.defineProperty(f, "webkitRelativePath", { value: `app/src/f${i}.ts` });
      return f;
    });
    const collected = fromFileList(list);
    expect(collected?.kind === "files" && collected.files.length).toBe(MAX_FILES + 2);
    expect(collected?.kind === "files" && collected.notes.truncated).toBe(false);
  });
});

/** A dropped folder as the File and Directory Entries API gives it. */
function folder(name: string, children: FileSystemEntry[], opened: string[]): FileSystemDirectoryEntry {
  return {
    name,
    isFile: false,
    isDirectory: true,
    createReader: () => {
      opened.push(name);
      let done = false;
      return {
        readEntries: (ok: (entries: FileSystemEntry[]) => void) => {
          const batch = done ? [] : children;
          done = true;
          ok(batch);
        },
      };
    },
  } as unknown as FileSystemDirectoryEntry;
}
function entry(name: string, content = "x"): FileSystemFileEntry {
  return { name, isFile: true, isDirectory: false, file: (ok: (f: File) => void) => ok(new File([content], name)) } as unknown as FileSystemFileEntry;
}

describe("dropping a folder", () => {
  it("reads a folder's .shipbeltignore first and doesn't open the folders it excludes", async () => {
    const opened: string[] = [];
    const root = folder(
      "app",
      [
        folder("aaa", [entry("1.ts"), entry("2.ts")], opened),
        entry("b.gen.ts"),
        entry(".shipbeltignore", "aaa/\n*.gen.ts\n"),
        folder("src", [entry("pay.ts")], opened),
      ],
      opened,
    );
    const collected = await fromDropItems([{ entry: root, file: null }], () => {});
    expect(collected?.kind).toBe("files");
    if (collected?.kind !== "files") return;
    expect(collected.files.map((f) => f.path).sort()).toEqual([".shipbeltignore", "src/pay.ts"]);
    expect(opened).toEqual(["app", "src"]);
  });

  // Round 3: a folder's contents dropped as several items, the ignore file among them.
  it.each(["ignore file first", "folders first", "ignore file as a plain file"])(
    "applies a top-level .shipbeltignore to the other dropped items (%s)",
    async (order) => {
      const opened: string[] = [];
      const generated = folder("generated", Array.from({ length: MAX_FILES + 10 }, (_, i) => entry(`g${i}.ts`)), opened);
      const src = folder("src", [entry("pay.ts")], opened);
      const ignore =
        order === "ignore file as a plain file"
          ? { entry: null, file: new File(["generated/\n"], ".shipbeltignore") }
          : { entry: entry(".shipbeltignore", "generated/\n"), file: null };
      const folders = [
        { entry: generated, file: null },
        { entry: src, file: null },
      ];
      const items = order === "folders first" ? [...folders, ignore] : [ignore, ...folders];
      const collected = await fromDropItems(items, () => {});
      expect(collected?.kind).toBe("files");
      if (collected?.kind !== "files") return;
      expect(collected.files.map((f) => f.path).sort()).toEqual([".shipbeltignore", "src/pay.ts"]);
      expect(collected.notes.truncated).toBe(false);
      expect(opened).toEqual(["src"]);
    },
  );
});
