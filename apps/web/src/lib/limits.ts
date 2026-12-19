import { MAX_FILE_BYTES } from "@shipbelt/core";

export { MAX_FILE_BYTES };

/** Stop collecting files after this many (after node_modules, .git and binaries are left out). */
export const MAX_FILES = 20_000;

/** Most text we read in one scan, folder or ZIP. */
export const MAX_TOTAL_BYTES = 200 * 1024 * 1024;

/** Largest ZIP we open: it has to fit in the browser's memory in one piece. */
export const MAX_ZIP_BYTES = 300 * 1024 * 1024;
