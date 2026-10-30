import { useEffect, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { fileStatus, readBlob, showFileInFolder } from "../lib/ipc";
import { isCredential, isFiles, type FileStatus, type Item } from "../lib/types";
import { useCliptack } from "../store/useCliptack";
import { CredentialCard } from "./CredentialCard";

/**
 * The right half of the list view.
 *
 * It renders straight from `items[selected]` with no IPC of its own:
 * `search_items` already returns each row's full `content`, so arrowing through
 * the list stays instant. The one exception is revealing a password, which is a
 * deliberate click.
 */
export function PreviewPane() {
  const items = useCliptack((s) => s.items);
  const selected = useCliptack((s) => s.selected);
  const folders = useCliptack((s) => s.folders);
  const openFolderMenu = useCliptack((s) => s.openFolderMenu);

  const item = items[selected];

  if (!item) {
    return (
      <div className="flex min-w-0 flex-1 items-center justify-center text-[12px] text-zinc-600">
        Nothing selected
      </div>
    );
  }

  const folder = folders.find((f) => f.id === item.folderId);

  return (
    <div className="flex min-w-0 flex-1 flex-col">
      <div className="flex shrink-0 items-center gap-2 border-b border-edge px-4 py-2">
        <span className="truncate text-[12px] text-zinc-100">{item.title || "(empty)"}</span>
        <span
          className={[
            "shrink-0 rounded px-1.5 py-0.5 text-[10px] uppercase tracking-wide",
            isCredential(item) ? "bg-accent/15 text-accent" : "bg-panelalt text-zinc-500",
          ].join(" ")}
        >
          {isCredential(item) ? "cred" : item.kind === "note" ? "note" : item.contentType}
        </span>
        {/* Only a chip: the body stays plain text. The HTML came off someone
            else's clipboard and is never rendered in the panel. */}
        {item.hasHtml && (
          <span
            className="shrink-0 rounded bg-panelalt px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-zinc-500"
            title="Pastes with its formatting. Ctrl+T → Plain text pastes it without"
          >
            formatted
          </span>
        )}
        {/* What `sort:used` ranks by. Shown only once it is non-zero, so a
            history full of "used 0×" does not add noise to every row. */}
        {item.useCount > 0 && (
          <span
            className="ml-auto shrink-0 text-[11px] tabular-nums text-zinc-500"
            title="Times copied or pasted from Cliptack. Rank by this with sort:used"
          >
            used {item.useCount}×
          </span>
        )}
        <button
          onClick={openFolderMenu}
          title="Move to folder (Ctrl+M)"
          className={[
            "shrink-0 truncate text-[11px] hover:text-zinc-200",
            folder ? "text-zinc-500" : "text-zinc-600",
            item.useCount > 0 ? "" : "ml-auto",
          ].join(" ")}
        >
          {folder ? folder.name : "Add to folder"}
        </button>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">
        <Body item={item} />
      </div>

      <Hints item={item} />
    </div>
  );
}

function Body({ item }: { item: Item }) {
  if (isCredential(item)) {
    return <CredentialCard item={item} />;
  }

  if (item.contentType === "image" && item.blobPath) {
    return <ImageBody relPath={item.blobPath} text={item.ocrText} />;
  }

  if (isFiles(item)) {
    return <FilesBody item={item} />;
  }

  if (item.kind === "note") {
    return (
      <div className="prose-cliptack text-[13px] leading-6 text-zinc-200">
        {/* GFM: the note editor writes checklists, strikethrough and tables. */}
        <ReactMarkdown remarkPlugins={[remarkGfm]}>{item.content || "*This note is empty.*"}</ReactMarkdown>
      </div>
    );
  }

  return (
    <pre className="select-text whitespace-pre-wrap break-words font-mono text-[12px] leading-[1.6] text-zinc-300">
      {item.content || ""}
    </pre>
  );
}

/** Same object-URL discipline as the row thumbnails: revoked on unmount. */
function ImageBody({ relPath, text }: { relPath: string; text: string | null }) {
  const [url, setUrl] = useState<string | null>(null);
  const [size, setSize] = useState<{ w: number; h: number } | null>(null);

  useEffect(() => {
    let cancelled = false;
    let objectUrl: string | undefined;

    void readBlob(relPath)
      .then((blob) => {
        if (cancelled) return;
        objectUrl = URL.createObjectURL(blob);
        setUrl(objectUrl);
      })
      .catch(() => undefined);

    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [relPath]);

  if (!url) return <div className="h-32 rounded border border-edge bg-panelalt" />;
  return (
    <div>
      <img
        src={url}
        alt=""
        onLoad={(e) =>
          setSize({ w: e.currentTarget.naturalWidth, h: e.currentTarget.naturalHeight })
        }
        className="max-h-full max-w-full rounded object-contain"
      />
      {/* The pixel size of what is on the clipboard, which the scaled-down
          preview cannot show. */}
      {size && (
        <p className="mt-2 text-[11px] tabular-nums text-zinc-500">
          {size.w} × {size.h} px
        </p>
      )}
      {/* What search matched on, and what Ctrl+T pastes. Selectable, so a
          single word can be copied out of it by hand. */}
      {text && (
        <div className="mt-3 border-t border-edge pt-2">
          <p className="mb-1 text-[10px] uppercase tracking-wide text-zinc-500">Text in image</p>
          <pre className="select-text whitespace-pre-wrap break-words font-mono text-[12px] leading-[1.6] text-zinc-300">
            {text}
          </pre>
        </div>
      )}
    </div>
  );
}

/**
 * The one preview that asks Rust for something: whether each file is still
 * there. Cliptack keeps the paths, not the files, so a moved or deleted file
 * is noticed here rather than by watching the disk.
 */
function FilesBody({ item }: { item: Item }) {
  const [status, setStatus] = useState<FileStatus[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const check = () =>
      void fileStatus(item.id)
        .then((s) => !cancelled && setStatus(s))
        .catch((e) => !cancelled && setError(String(e)));
    setStatus(null);
    setError(null);
    check();
    // The panel is hidden, not unmounted, so the same item can still be
    // selected when it next opens -- after the file was moved in between.
    window.addEventListener("focus", check);
    return () => {
      cancelled = true;
      window.removeEventListener("focus", check);
    };
  }, [item.id, item.updatedAt]);

  // Until the check answers, the paths alone: they are already in `content`.
  const rows: FileStatus[] =
    status ??
    (item.content ?? "")
      .split("\n")
      .filter(Boolean)
      .map((path) => ({ path, exists: true, isDir: false, size: null }));
  const missing = status ? status.filter((s) => !s.exists).length : 0;

  return (
    <div>
      {missing > 0 && (
        <p className="mb-2 text-[11px] text-amber-400">
          {missing === rows.length
            ? rows.length === 1
              ? "This file is no longer where it was copied from."
              : "None of these are where they were copied from any more."
            : `${missing} of ${rows.length} ${
                missing === 1 ? "is no longer where it was" : "are no longer where they were"
              } copied from. Pasting copies the rest.`}
        </p>
      )}
      {error && <p className="mb-2 text-[11px] text-red-400">{error}</p>}
      <ul className="space-y-1">
        {rows.map((f) => {
          const { name, dir } = splitPath(f.path);
          return (
            <li key={f.path} className="group/file flex items-center gap-2">
              <div className="min-w-0 flex-1">
                <div
                  className={[
                    "truncate text-[13px]",
                    f.exists ? "text-zinc-200" : "text-zinc-600 line-through",
                  ].join(" ")}
                  title={f.path}
                >
                  {name}
                </div>
                <div className="truncate text-[11px] text-zinc-500" title={f.path}>
                  {!f.exists && status ? "missing · " : ""}
                  {f.isDir ? "folder · " : ""}
                  {dir}
                  {f.size !== null && <> · {formatBytes(f.size)}</>}
                </div>
              </div>
              {f.exists && status && (
                <button
                  onClick={() =>
                    void showFileInFolder(item.id, f.path).catch((e) => setError(String(e)))
                  }
                  className="shrink-0 rounded px-1.5 py-0.5 text-[11px] text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"
                >
                  Show in folder
                </button>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/** Splits on either separator, so a path copied on any platform reads right. */
function splitPath(path: string): { name: string; dir: string } {
  const trimmed = path.replace(/[\\/]+$/, "");
  const cut = Math.max(trimmed.lastIndexOf("\\"), trimmed.lastIndexOf("/"));
  // A drive root ("D:\") has no name of its own; show it whole.
  if (cut < 0 || trimmed.length === 0) return { name: path, dir: "" };
  return { name: trimmed.slice(cut + 1), dir: trimmed.slice(0, cut + 1) };
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

function Hints({ item }: { item: Item }) {
  // Delete is on every variant. It is the one action with a consequence, and
  // the row's ✕ only shows on hover -- a keyboard user would otherwise never
  // meet it.
  const hints = isCredential(item)
    ? [
        ["↵", "username"],
        ["Ctrl+⇧+C", "password"],
        ["Ctrl+⇧+E", "edit"],
        ["Ctrl+M", "folder"],
        ["Ctrl+⌫", "delete"],
      ]
    : item.kind === "note"
      ? [
          ["↵", "copy"],
          ["Ctrl+⇧+E", "edit"],
          ["Ctrl+Q", "QR"],
          ["Ctrl+M", "folder"],
          ["Ctrl+⌫", "delete"],
        ]
      : isFiles(item)
        ? [
            ["↵", "paste files"],
            ["Ctrl+T", "as paths"],
            ["Ctrl+M", "folder"],
            ["Ctrl+⌫", "delete"],
          ]
      : item.contentType === "image"
        ? [
            ["↵", "copy"],
            // Only once there is text: both act on it, not on the picture.
            ...(item.ocrText ? [["Ctrl+T", "as text"], ["Ctrl+Q", "QR"]] : []),
            ["Ctrl+M", "folder"],
            ["Ctrl+⌫", "delete"],
          ]
        : [
            ["↵", "copy"],
            ["Ctrl+Q", "QR"],
            ["Ctrl+M", "folder"],
            ["Ctrl+⌫", "delete"],
          ];

  return (
    <div className="flex shrink-0 items-center gap-3 border-t border-edge px-4 py-2 text-[11px] text-zinc-500">
      {hints.map(([key, label]) => (
        <span key={label}>
          <span className="text-zinc-300">{key}</span> {label}
        </span>
      ))}
    </div>
  );
}
