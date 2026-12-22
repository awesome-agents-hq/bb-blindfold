// Output scrubbing: replace known secret values in text with a stable marker.
//
// This is defense in depth, not a boundary. It catches a value that appears
// verbatim, JSON-escaped, URL-encoded or base64-encoded (aligned at the start
// of the value). A command that transforms the value (reverses it, splits it,
// re-encodes it another way) defeats it. The approval form that shows the full
// command line is the control against that.

export interface ScrubSecret {
  name: string;
  value: string;
}

interface Needle {
  text: string;
  marker: string;
}

function variantsOf(secret: ScrubSecret): Needle[] {
  const marker = `[secret:${secret.name}]`;
  const json = JSON.stringify(secret.value).slice(1, -1);
  const candidates = [
    secret.value,
    json,
    encodeURIComponent(secret.value),
    Buffer.from(secret.value, "utf8").toString("base64"),
    Buffer.from(secret.value, "utf8").toString("base64url"),
  ];
  const seen = new Set<string>();
  const needles: Needle[] = [];
  for (const text of candidates) {
    if (text === "" || seen.has(text)) continue;
    seen.add(text);
    needles.push({ text, marker });
  }
  return needles;
}

/** Build a function that scrubs every given secret from a string. */
export function buildScrubber(secrets: readonly ScrubSecret[]): (text: string) => string {
  // Longest needles first so a value containing another value is replaced whole.
  const needles = secrets.flatMap(variantsOf).sort((a, b) => b.text.length - a.text.length);
  return (text: string): string => {
    let result = text;
    for (const needle of needles) {
      if (result.includes(needle.text)) result = result.split(needle.text).join(needle.marker);
    }
    return result;
  };
}
