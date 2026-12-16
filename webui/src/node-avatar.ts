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

/// Preset avatar tokens accepted by the node command layer. Each token maps
/// to one emoji rendered on every surface that shows a node avatar.
export const NODE_AVATAR_PRESETS: ReadonlyArray<{ token: string; emoji: string }> = [
  { token: "cat", emoji: "🐱" },
  { token: "dog", emoji: "🐶" },
  { token: "fox", emoji: "🦊" },
  { token: "panda", emoji: "🐼" },
  { token: "bear", emoji: "🐻" },
  { token: "lion", emoji: "🦁" },
  { token: "frog", emoji: "🐸" },
  { token: "octopus", emoji: "🐙" },
  { token: "whale", emoji: "🐳" },
  { token: "unicorn", emoji: "🦄" },
  { token: "penguin", emoji: "🐧" },
  { token: "owl", emoji: "🦉" },
  { token: "moon", emoji: "🌙" },
  { token: "sun", emoji: "☀️" },
  { token: "star", emoji: "⭐" },
  { token: "clover", emoji: "🍀" },
];

const IMAGE_AVATAR_PATTERN = /^data:image\/(?:png|jpeg|jpg|webp);base64,/;

export function nodeAvatarImage(token: string | null | undefined): string | null {
  return token && IMAGE_AVATAR_PATTERN.test(token) ? token : null;
}

export function nodeAvatarEmoji(token: string | null | undefined): string | null {
  if (!token || nodeAvatarImage(token)) return null;
  return NODE_AVATAR_PRESETS.find((preset) => preset.token === token)?.emoji ?? null;
}
