import { parentPort, workerData } from "node:worker_threads";
import { load } from "cheerio";

// No browser execution. A disposable worker isolates pathological parse time.
export type IdentityControl = { label: string; visibleLabel: string };
export type IdentityPart =
  | string
  | { text: string; control: IdentityControl; artwork: boolean };
export type PageFacts = {
  text: string;
  identityParts: IdentityPart[];
  primaryText: IdentityPart[][];
  identityHints: IdentityPart[];
  visibleTextLength: number;
  fields: string[];
  opaque: string[];
};

type Node = {
  type: string;
  name?: string;
  data?: string;
  attribs?: Record<string, string>;
  children?: Node[];
};

function inspect(html: string): PageFacts {
  const $ = load(html);
  const roots = $.root().get() as Node[];
  type TextGroup = { text: IdentityPart[] };
  type Label = { forId?: string; text: string[] };
  const partText = (part: IdentityPart) =>
    typeof part === "string" ? part : part.text;
  function contextPart(
    text: string,
    control?: IdentityControl,
    artwork = false,
  ): IdentityPart {
    return control ? { text, control, artwork } : text;
  }
  type Frame = {
    node: Node;
    inBody: boolean;
    inSvg: boolean;
    label?: Label;
    primary?: TextGroup;
    control?: IdentityControl;
    exit?: boolean;
  };
  const stack: Frame[] = roots.map((node) => ({
    node,
    inBody: false,
    inSvg: false,
  }));
  const labelsById = new Map<string, Label>();
  const controls: {
    attrs: Record<string, string>;
    label?: Label;
    preceding: string;
  }[] = [];
  const text: IdentityPart[] = [];
  const primaryGroups: TextGroup[] = [];
  const identityHints: IdentityPart[] = [];
  const fields = new Set<string>();
  const opaque = new Set<string>();
  const ignored = new Set(["style", "noscript"]);
  const block = new Set([
    "address",
    "article",
    "aside",
    "button",
    "div",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "header",
    "li",
    "main",
    "nav",
    "p",
    "section",
    "table",
    "td",
    "th",
  ]);
  const embeds = new Set(["iframe", "frame", "object", "embed"]);
  let nodes = 0;
  let visibleTextLength = 0;
  let hasScripts = false;
  let preceding = "";

  // HTML parsing may discard legacy frames placed in a body. Conservatively
  // mark them opaque rather than assuming their uninspected content is harmless.
  if (/<frame(?=[\s/>])/i.test(html))
    opaque.add("Page embeds content that could not be inspected in a frame.");

  while (stack.length) {
    const frame = stack.pop()!;
    const { node } = frame;
    const name = node.name?.toLowerCase() ?? "";
    if (frame.exit) {
      if (block.has(name)) text.push(contextPart(" ", frame.control));
      continue;
    }
    if (++nodes > 60000) throw new Error("HTML node budget exceeded");
    const attrs = node.attribs ?? {};
    if (ignored.has(name)) continue;
    if (
      name === "template" &&
      !["open", "closed"].includes(attrs.shadowrootmode?.toLowerCase())
    )
      continue;
    const inBody = frame.inBody || name === "body";
    const inSvg =
      name === "foreignobject" ? false : frame.inSvg || name === "svg";
    if (name === "script") {
      hasScripts = true;
      const code = (node.children ?? [])
        .map((child) => child.data ?? "")
        .join("");
      // Only a conservative static signal; never execute script or load its source.
      if (
        /\b(?:location\s*(?:\.\s*(?:href|assign|replace)|\[\s*["'](?:href|assign|replace)["']\s*\])?\s*(?:=|\())/i.test(
          code,
        )
      )
        opaque.add(
          "Page contains a possible JavaScript redirect that could not be inspected.",
        );
      continue;
    }
    if (embeds.has(name))
      opaque.add(
        "Page embeds content that could not be inspected in a " + name + ".",
      );
    if (
      name === "meta" &&
      attrs["http-equiv"]?.toLowerCase().trim() === "refresh"
    )
      opaque.add("Page uses a meta refresh that may change the destination.");
    const control =
      name === "button" || (name === "a" && "href" in attrs)
        ? {
            visibleLabel: "",
            label: [attrs["aria-label"], attrs.title]
              .filter(Boolean)
              .join(" ")
              .slice(0, 512),
          }
        : frame.control;
    const label =
      name === "label"
        ? { forId: attrs.for, text: [] as string[] }
        : frame.label;
    if (name === "label" && label?.forId) labelsById.set(label.forId, label);
    const primary =
      !inSvg && (name === "h1" || name === "title")
        ? { text: [] as IdentityPart[] }
        : frame.primary;
    if (!inSvg && (name === "h1" || name === "title") && primary)
      primaryGroups.push(primary);
    if (!inSvg && node.type === "text") {
      const data = node.data ?? "";
      text.push(contextPart(data, control));
      if (control) {
        if (control.label.length < 512)
          control.label = (control.label + " " + data).slice(0, 512);
        if (control.visibleLabel.length < 512)
          control.visibleLabel = (control.visibleLabel + data).slice(0, 512);
      }
      if (inBody) {
        visibleTextLength += data.trim().length;
        if (data.trim())
          preceding = (preceding + " " + data.trim()).slice(-256);
      }
      label?.text.push(data);
      primary?.text.push(contextPart(data, control));
      if (data.trim().length <= 128 && data.trim())
        identityHints.push(contextPart(data.trim(), control));
    }
    // Include semantic attributes in matching, but never form values.
    if (!inSvg)
      for (const key of ["title", "alt", "placeholder", "aria-label"])
        if (attrs[key]) {
          const value = attrs[key];
          const artwork = name === "img";
          text.push(contextPart(" " + value + " ", control, artwork));
          if (value.length <= 256)
            identityHints.push(contextPart(value, control, artwork));
        }
    const editable =
      attrs.contenteditable !== undefined &&
      ["", "true", "plaintext-only"].includes(
        attrs.contenteditable.toLowerCase(),
      );
    if (
      !inSvg &&
      (["input", "textarea", "select"].includes(name) || editable) &&
      attrs.type?.toLowerCase() !== "hidden"
    ) {
      controls.push({ attrs, label, preceding });
      preceding = "";
    }
    if (block.has(name)) {
      text.push(contextPart(" ", control));
      stack.push({ ...frame, control, exit: true });
    }
    const children = node.children ?? [];
    for (let i = children.length - 1; i >= 0; i--)
      stack.push({ node: children[i], inBody, inSvg, label, primary, control });
  }

  // Cap label text inspected per associated control and cache extraction.
  const labelText = new Map<Label, string>();
  const getLabelText = (label?: Label) => {
    if (!label) return undefined;
    if (!labelText.has(label))
      labelText.set(label, label.text.join(" ").slice(0, 1024));
    return labelText.get(label);
  };
  for (const { attrs, label, preceding } of controls) {
    if (attrs.type?.toLowerCase() === "password") fields.add("password");
    const connectedLabel = attrs.id ? labelsById.get(attrs.id) : undefined;
    const labels = [
      attrs.type,
      attrs.name,
      attrs.id,
      attrs.autocomplete,
      attrs.placeholder,
      attrs["aria-label"],
      getLabelText(label),
      getLabelText(connectedLabel),
      preceding,
    ]
      .filter(Boolean)
      .join(" ")
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .toLowerCase()
      .replace(/[_-]/g, " ");
    if (/\bcc number\b|\bcard\s*(?:number|no)\b|\bcardnumber\b/.test(labels))
      fields.add("card");
    if (/\bcc csc\b|\bcvv2?\b|\bcvc2?\b|\bcard security code\b/.test(labels))
      fields.add("cvv");
    if (/\botp\b|\bone time (?:code|password|passcode)\b/.test(labels))
      fields.add("otp");
    if (/\b(?:upi\s*)?pin\b|\bupiPin\b/i.test(labels)) fields.add("pin");
  }

  if (visibleTextLength < 30 || (hasScripts && visibleTextLength < 120))
    opaque.add("Too little static page text for a reliable assessment.");
  return {
    text: text.map(partText).join("").replace(/\s+/g, " "),
    identityParts: text,
    primaryText: primaryGroups.map((group) => group.text),
    identityHints,
    fields: [...fields],
    opaque: [...opaque],
    visibleTextLength,
  };
}

if (!parentPort) throw new Error("Parser must run in a worker");
try {
  parentPort.postMessage({ facts: inspect(workerData.html) });
} catch {
  parentPort.postMessage({
    error: "Page parsing failed or exceeded its node budget",
  });
}
