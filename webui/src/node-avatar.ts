// 节点头像：数据模型里没有头像字段，所以用名称首字 + 由节点 ID 派生的稳定色相，
// 保证同一节点在任何页面、任何设备上看起来一致。
const LATIN_SPLIT = /[^\p{L}\p{N}]+/u;

function isWide(char: string): boolean {
  const code = char.codePointAt(0) ?? 0;
  return code >= 0x2e80 && code <= 0xfffd;
}

export type NodeAvatar = { initials: string; hue: number };

export function nodeAvatar(name: string | null | undefined, seed: string): NodeAvatar {
  let hash = 2166136261;
  for (const char of seed) {
    hash ^= char.codePointAt(0) ?? 0;
    hash = Math.imul(hash, 16777619);
  }
  const hue = Math.abs(hash) % 360;
  const trimmed = (name ?? "").trim();
  if (!trimmed) return { initials: "?", hue };
  if (isWide(trimmed[0])) return { initials: trimmed.slice(0, 1), hue };
  const words = trimmed.split(LATIN_SPLIT).filter(Boolean);
  if (words.length >= 2) return { initials: (words[0][0] + words[1][0]).toUpperCase(), hue };
  return { initials: trimmed.slice(0, Math.min(2, trimmed.length)).toUpperCase(), hue };
}
