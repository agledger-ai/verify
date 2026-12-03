/**
 * The HTML form of a record's audit export (`?format=html`) carries the whole
 * JSON export in one `<script type="application/json"
 * id="agledger-audit-export">` element. The Server writes every `<` inside it
 * as `<`, so the element's text is the JSON export as served and parses
 * back to the same value.
 */

export const EMBEDDED_EXPORT_ELEMENT_ID = 'agledger-audit-export';

const EMBEDDED_EXPORT = /<script\b[^>]*\bid\s*=\s*["']?agledger-audit-export["']?[^>]*>([\s\S]*?)<\/script\s*>/gi;

/** True when the text is markup rather than JSON: its first character, past a BOM and whitespace, is `<`. */
export function looksLikeHtml(text: string): boolean {
  return /^﻿?\s*</.test(text);
}

/**
 * The JSON text of the export embedded in an HTML audit export. Throws when
 * the page holds no such element, or more than one: a page with two would
 * leave the verdict depending on which one was read.
 */
export function embeddedAuditExportJson(html: string): string {
  const found = [...html.matchAll(EMBEDDED_EXPORT)];
  if (found.length === 0) {
    throw new Error(`it is HTML with no <script id="${EMBEDDED_EXPORT_ELEMENT_ID}"> element holding an export`);
  }
  if (found.length > 1) {
    throw new Error(`it is HTML with ${found.length} <script id="${EMBEDDED_EXPORT_ELEMENT_ID}"> elements; an export page carries one`);
  }
  return found[0]?.[1] ?? '';
}
