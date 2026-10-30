import { useEffect, useMemo } from "react";
import { useCliptack } from "../store/useCliptack";

/** The blank border scanners need around a code, in modules. */
const QUIET = 4;

/**
 * The selection as a QR code, opened with Ctrl+Q, for picking a clip up with a
 * phone's camera. Nothing leaves the machine: Rust encodes, this draws.
 *
 * Always black on white whatever the theme -- a light-on-dark code is one many
 * phone scanners refuse to read. Owns the keyboard while open, as the "paste
 * as" menu does, so the list does not move underneath it.
 */
export function QrView() {
  const qr = useCliptack((s) => s.qr);
  const closeQr = useCliptack((s) => s.closeQr);

  // One path for every dark module: a 57×57 code is ~1,600 squares, and as
  // separate elements that is a lot of DOM for a picture.
  const path = useMemo(() => {
    if (!qr) return "";
    const { width, modules } = qr.matrix;
    let d = "";
    for (let i = 0; i < modules.length; i++) {
      if (modules[i]) d += `M${(i % width) + QUIET} ${Math.floor(i / width) + QUIET}h1v1h-1z`;
    }
    return d;
  }, [qr]);

  useEffect(() => {
    if (!qr) return;
    const onKeyDown = (e: KeyboardEvent) => {
      e.stopPropagation();
      if (e.key === "Escape" || e.key === "Enter" || (e.ctrlKey && e.key.toLowerCase() === "q")) {
        e.preventDefault();
        closeQr();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [qr, closeQr]);

  if (!qr) return null;
  const side = qr.matrix.width + QUIET * 2;

  return (
    <div
      className="absolute inset-0 z-40 flex items-center justify-center bg-black/50"
      onMouseDown={closeQr}
    >
      <div
        onMouseDown={(e) => e.stopPropagation()}
        className="w-72 overflow-hidden rounded-lg border border-edge bg-panel shadow-xl"
      >
        <div className="border-b border-edge px-3 py-2">
          <p className="truncate text-[12px] text-zinc-200">{qr.title}</p>
          <p className="text-[10px] leading-4 text-zinc-600">
            Point your phone's camera at it · Esc closes
          </p>
        </div>
        <div className="flex justify-center p-4">
          <svg
            viewBox={`0 0 ${side} ${side}`}
            width={232}
            height={232}
            shapeRendering="crispEdges"
            role="img"
            aria-label={`QR code for ${qr.title}`}
            className="rounded"
          >
            <rect width={side} height={side} fill="#fff" />
            <path d={path} fill="#000" />
          </svg>
        </div>
      </div>
    </div>
  );
}
