import { forwardRef, useImperativeHandle, useRef, type ReactNode } from "react";
import type { Lang } from "@shipbelt/core";
import { APP, tr } from "../i18n";
import { ArchiveIcon, FolderIcon, PlayIcon, UploadIcon } from "./Icons";

export interface DropZoneHandle {
  /** Move keyboard focus to the first button (after "Check another project"). */
  focus(): void;
}

interface DropZoneProps {
  lang: Lang;
  /** A file is being dragged over the page. */
  dragging: boolean;
  /** Replaces the buttons while a scan runs. */
  busy: ReactNode;
  /** Shown above the buttons after a failed attempt. */
  error: ReactNode;
  /** `asZip`: the files came from the "Choose a ZIP" button. */
  onFiles(files: FileList, asZip: boolean): void;
  onSample(): void;
}

/**
 * The drop target. Dropping works anywhere on the page (App listens on the window);
 * this card shows where, and its buttons are the keyboard and touch way in.
 */
export const DropZone = forwardRef<DropZoneHandle, DropZoneProps>(function DropZone(
  { lang, dragging, busy, error, onFiles, onSample },
  ref,
) {
  const folderInput = useRef<HTMLInputElement>(null);
  const zipInput = useRef<HTMLInputElement>(null);
  const firstButton = useRef<HTMLButtonElement>(null);
  useImperativeHandle(ref, () => ({ focus: () => firstButton.current?.focus() }), []);

  const take = (input: HTMLInputElement, asZip: boolean) => {
    if (input.files && input.files.length > 0) onFiles(input.files, asZip);
    // Allow choosing the same folder again.
    input.value = "";
  };

  return (
    <section
      className={`dropzone${dragging ? " is-dragging" : ""}${busy ? " is-busy" : ""}`}
      aria-labelledby="dropzone-title"
    >
      <h2 className="visually-hidden" id="dropzone-title">
        {tr(APP.drop.label, lang)}
      </h2>
      {busy ?? (
        <>
          <div className="dropzone-icon" aria-hidden="true">
            <UploadIcon />
          </div>
          <p className="dropzone-title">
            <span className="only-pointer">{dragging ? tr(APP.drop.active, lang) : tr(APP.drop.title, lang)}</span>
            <span className="only-touch">{tr(APP.drop.titleTouch, lang)}</span>
          </p>
          {error}
          <div className="dropzone-actions">
            <button
              ref={firstButton}
              type="button"
              className="button button-primary"
              onClick={() => folderInput.current?.click()}
            >
              <FolderIcon />
              <span>{tr(APP.drop.chooseFolder, lang)}</span>
            </button>
            <span className="dropzone-or" aria-hidden="true">
              {tr(APP.drop.or, lang)}
            </span>
            <button type="button" className="button button-secondary" onClick={() => zipInput.current?.click()}>
              <ArchiveIcon />
              <span>{tr(APP.drop.chooseZip, lang)}</span>
            </button>
          </div>
          <p className="dropzone-hint">
            {tr(APP.drop.hint, lang)} <span className="only-pointer">{tr(APP.drop.browserUpload, lang)}</span>
          </p>
          <div className="sample">
            <button type="button" className="button button-ghost sample-button" onClick={onSample}>
              <PlayIcon />
              <span>{tr(APP.sample.button, lang)}</span>
            </button>
            <p className="sample-note">{tr(APP.sample.note, lang)}</p>
          </div>
        </>
      )}
      <input
        ref={(node) => {
          folderInput.current = node;
          // Not in React's attribute list: set it on the element.
          if (node) node.webkitdirectory = true;
        }}
        className="visually-hidden"
        type="file"
        multiple
        tabIndex={-1}
        aria-hidden="true"
        data-testid="folder-input"
        onChange={(event) => take(event.currentTarget, false)}
      />
      <input
        ref={zipInput}
        className="visually-hidden"
        type="file"
        accept=".zip,application/zip,application/x-zip-compressed"
        tabIndex={-1}
        aria-hidden="true"
        data-testid="zip-input"
        onChange={(event) => take(event.currentTarget, true)}
      />
    </section>
  );
});
