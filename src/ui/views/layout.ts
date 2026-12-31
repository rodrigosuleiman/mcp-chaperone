import { escapeHtml, shownHtml } from "../escape.js";

export interface PageOptions {
  /** Title of the page: fixed text, never a recorded value. */
  readonly title: string;
  /** The page's own content, already HTML. */
  readonly body: string;
  /** Name of the approver who is signed in. Without one, the page has no navigation. */
  readonly approver?: string | undefined;
  /**
   * The value tied to the session of whoever is signed in. The page's script
   * reads it here and repeats it in the header of every request it sends.
   */
  readonly csrf?: string | undefined;
  /** Reload the page every this many seconds. */
  readonly refreshSeconds?: number | undefined;
}

/**
 * A whole page. The script and the style sheet are files of this server:
 * the page itself holds neither, and loads nothing from anywhere else.
 */
export function page(options: PageOptions): string {
  const refresh =
    options.refreshSeconds === undefined
      ? ""
      : `<meta http-equiv="refresh" content="${String(options.refreshSeconds)}">`;
  const csrf =
    options.csrf === undefined
      ? ""
      : `<meta name="chaperone-csrf" content="${escapeHtml(options.csrf)}">`;
  const navigation =
    options.approver === undefined
      ? ""
      : `<nav><a href="/">Pending</a><a href="/history">History</a><a href="/audit">Audit trail</a>` +
        `<span class="who">Signed in as ${shownHtml(options.approver)}</span>` +
        `<button type="button" id="logout">Sign out</button></nav>`;
  return (
    `<!doctype html>\n<html lang="en"><head><meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width, initial-scale=1">${refresh}${csrf}` +
    `<title>${escapeHtml(options.title)} - chaperone</title>` +
    `<link rel="stylesheet" href="/static/style.css">` +
    `<script src="/static/app.js" defer></script></head>` +
    `<body>${navigation}<main><h1>${escapeHtml(options.title)}</h1>${options.body}</main></body></html>\n`
  );
}
