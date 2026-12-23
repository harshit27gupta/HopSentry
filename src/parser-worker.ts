import { parentPort, workerData } from "node:worker_threads";
import { load } from "cheerio";

// No browser execution. Parse and inspect the document in a disposable worker
// because even the parser itself can take pathological time on untrusted HTML.
export type PageFacts = {
  text: string;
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

function inspect(html: string, finalUrl: string): PageFacts {
  const $ = load(html);
  const roots = $.root().get() as Node[];
  type Label = { forId?: string; text: string[] };
  type Frame = { node: Node; inBody: boolean; label?: Label };
  const stack: Frame[] = roots.map((node) => ({ node, inBody: false }));
  const labelsById = new Map<string, Label>();
  const controls: { attrs: Record<string, string>; label?: Label }[] = [];
  const text: string[] = [];
  const fields = new Set<string>();
  const opaque = new Set<string>();
  const ignored = new Set(["script", "style", "noscript", "template", "svg"]);
  let nodes = 0;
  let visibleTextLength = 0;
  const origin = new URL(finalUrl).origin;

  while (stack.length) {
    const frame = stack.pop()!;
    const { node } = frame;
    if (++nodes > 60000) throw new Error("HTML node budget exceeded");
    const name = node.name?.toLowerCase() ?? "";
    const attrs = node.attribs ?? {};
    if (ignored.has(name)) continue;
    const inBody = frame.inBody || name === "body";
    const label =
      name === "label"
        ? { forId: attrs.for, text: [] as string[] }
        : frame.label;
    if (name === "label" && label?.forId) labelsById.set(label.forId, label);
    if (node.type === "text") {
      const data = node.data ?? "";
      text.push(data);
      if (inBody) visibleTextLength += data.trim().length;
      label?.text.push(data);
    }
    if (
      name === "meta" &&
      attrs["http-equiv"]?.toLowerCase().trim() === "refresh"
    )
      opaque.add("Page uses a meta refresh that may change the destination.");
    if (name === "iframe") {
      try {
        if (
          "srcdoc" in attrs ||
          !attrs.src ||
          new URL(attrs.src, finalUrl).origin !== origin
        )
          opaque.add(
            "Page embeds content that could not be inspected in an iframe.",
          );
      } catch {
        opaque.add(
          "Page embeds content that could not be inspected in an iframe.",
        );
      }
    }
    // Include semantic attributes in deterministic matching, but never form values.
    for (const key of ["title", "alt", "placeholder", "aria-label"])
      if (attrs[key]) text.push(attrs[key]);
    if (
      (name === "input" || name === "textarea" || name === "select") &&
      attrs.type?.toLowerCase() !== "hidden"
    )
      controls.push({ attrs, label });
    const children = node.children ?? [];
    for (let i = children.length - 1; i >= 0; i--)
      stack.push({ node: children[i], inBody, label });
  }

  // Cap label text inspected per associated control and cache extraction.
  const labelText = new Map<Label, string>();
  const getLabelText = (label?: Label) => {
    if (!label) return undefined;
    if (!labelText.has(label))
      labelText.set(label, label.text.join(" ").slice(0, 1024));
    return labelText.get(label);
  };
  for (const { attrs, label } of controls) {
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

  if (visibleTextLength < 30)
    opaque.add("Too little static page text for a reliable assessment.");
  return {
    text: text.join(" ").replace(/\s+/g, " "),
    fields: [...fields],
    opaque: [...opaque],
    visibleTextLength,
  };
}

if (!parentPort) throw new Error("Parser must run in a worker");
try {
  parentPort.postMessage({
    facts: inspect(workerData.html, workerData.finalUrl),
  });
} catch {
  parentPort.postMessage({
    error: "Page parsing failed or exceeded its node budget",
  });
}
