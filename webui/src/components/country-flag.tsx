import { Globe2 } from "lucide-react";

const FLAG_URLS = import.meta.glob<string>("../assets/flags/*.svg", {
  eager: true,
  query: "?url",
  import: "default",
});

const FLAGS: Record<string, string> = {};
for (const [path, url] of Object.entries(FLAG_URLS)) {
  const code = path.split("/").pop()?.replace(/\.svg$/, "").toLowerCase();
  if (code) FLAGS[code] = url;
}

type CountryName = { zh: string; en: string };

const COUNTRIES: Record<string, CountryName> = {
  cn: { zh: "中国", en: "China" },
  hk: { zh: "中国香港", en: "Hong Kong" },
  tw: { zh: "中国台湾", en: "Taiwan" },
  mo: { zh: "中国澳门", en: "Macao" },
  jp: { zh: "日本", en: "Japan" },
  kr: { zh: "韩国", en: "South Korea" },
  sg: { zh: "新加坡", en: "Singapore" },
  us: { zh: "美国", en: "United States" },
  gb: { zh: "英国", en: "United Kingdom" },
  de: { zh: "德国", en: "Germany" },
  fr: { zh: "法国", en: "France" },
  nl: { zh: "荷兰", en: "Netherlands" },
  be: { zh: "比利时", en: "Belgium" },
  ch: { zh: "瑞士", en: "Switzerland" },
  at: { zh: "奥地利", en: "Austria" },
  se: { zh: "瑞典", en: "Sweden" },
  no: { zh: "挪威", en: "Norway" },
  fi: { zh: "芬兰", en: "Finland" },
  dk: { zh: "丹麦", en: "Denmark" },
  pl: { zh: "波兰", en: "Poland" },
  cz: { zh: "捷克", en: "Czechia" },
  es: { zh: "西班牙", en: "Spain" },
  pt: { zh: "葡萄牙", en: "Portugal" },
  it: { zh: "意大利", en: "Italy" },
  gr: { zh: "希腊", en: "Greece" },
  ie: { zh: "爱尔兰", en: "Ireland" },
  ca: { zh: "加拿大", en: "Canada" },
  au: { zh: "澳大利亚", en: "Australia" },
  nz: { zh: "新西兰", en: "New Zealand" },
  in: { zh: "印度", en: "India" },
  id: { zh: "印度尼西亚", en: "Indonesia" },
  my: { zh: "马来西亚", en: "Malaysia" },
  th: { zh: "泰国", en: "Thailand" },
  vn: { zh: "越南", en: "Vietnam" },
  ph: { zh: "菲律宾", en: "Philippines" },
  tr: { zh: "土耳其", en: "Türkiye" },
  ae: { zh: "阿联酋", en: "United Arab Emirates" },
  sa: { zh: "沙特阿拉伯", en: "Saudi Arabia" },
  il: { zh: "以色列", en: "Israel" },
  br: { zh: "巴西", en: "Brazil" },
  mx: { zh: "墨西哥", en: "Mexico" },
  ar: { zh: "阿根廷", en: "Argentina" },
  cl: { zh: "智利", en: "Chile" },
  za: { zh: "南非", en: "South Africa" },
  eg: { zh: "埃及", en: "Egypt" },
  ru: { zh: "俄罗斯", en: "Russia" },
  ua: { zh: "乌克兰", en: "Ukraine" },
  kz: { zh: "哈萨克斯坦", en: "Kazakhstan" },
  pk: { zh: "巴基斯坦", en: "Pakistan" },
  bd: { zh: "孟加拉国", en: "Bangladesh" },
  lk: { zh: "斯里兰卡", en: "Sri Lanka" },
  mm: { zh: "缅甸", en: "Myanmar" },
  kh: { zh: "柬埔寨", en: "Cambodia" },
  la: { zh: "老挝", en: "Laos" },
  mn: { zh: "蒙古", en: "Mongolia" },
  np: { zh: "尼泊尔", en: "Nepal" },
  ge: { zh: "格鲁吉亚", en: "Georgia" },
  az: { zh: "阿塞拜疆", en: "Azerbaijan" },
  ro: { zh: "罗马尼亚", en: "Romania" },
  hu: { zh: "匈牙利", en: "Hungary" },
  bg: { zh: "保加利亚", en: "Bulgaria" },
  hr: { zh: "克罗地亚", en: "Croatia" },
  rs: { zh: "塞尔维亚", en: "Serbia" },
  sk: { zh: "斯洛伐克", en: "Slovakia" },
  si: { zh: "斯洛文尼亚", en: "Slovenia" },
  lt: { zh: "立陶宛", en: "Lithuania" },
  lv: { zh: "拉脱维亚", en: "Latvia" },
  ee: { zh: "爱沙尼亚", en: "Estonia" },
  is: { zh: "冰岛", en: "Iceland" },
  lu: { zh: "卢森堡", en: "Luxembourg" },
  mt: { zh: "马耳他", en: "Malta" },
  cy: { zh: "塞浦路斯", en: "Cyprus" },
};

const REGION_ALIASES: Record<string, string> = {
  china: "cn", "中国": "cn",
  "hong kong": "hk", hongkong: "hk", "香港": "hk",
  taiwan: "tw", "台湾": "tw",
  macao: "mo", macau: "mo", "澳门": "mo",
  japan: "jp", "日本": "jp",
  "south korea": "kr", korea: "kr", "韩国": "kr",
  singapore: "sg", "新加坡": "sg",
  "united states": "us", usa: "us", america: "us", "美国": "us",
  "united kingdom": "gb", uk: "gb", britain: "gb", "英国": "gb",
  germany: "de", "德国": "de",
  france: "fr", "法国": "fr",
  netherlands: "nl", holland: "nl", "荷兰": "nl",
  canada: "ca", "加拿大": "ca",
  australia: "au", "澳大利亚": "au",
  "new zealand": "nz", "新西兰": "nz",
  india: "in", "印度": "in",
  indonesia: "id", "印度尼西亚": "id",
  malaysia: "my", "马来西亚": "my",
  thailand: "th", "泰国": "th",
  vietnam: "vn", "越南": "vn",
  philippines: "ph", "菲律宾": "ph",
  turkey: "tr", türkiye: "tr", "土耳其": "tr",
  "united arab emirates": "ae", uae: "ae", "阿联酋": "ae",
  "saudi arabia": "sa", "沙特阿拉伯": "sa",
  israel: "il", "以色列": "il",
  brazil: "br", "巴西": "br",
  mexico: "mx", "墨西哥": "mx",
  argentina: "ar", "阿根廷": "ar",
  chile: "cl", "智利": "cl",
  "south africa": "za", "南非": "za",
  egypt: "eg", "埃及": "eg",
  russia: "ru", "俄罗斯": "ru",
  ukraine: "ua", "乌克兰": "ua",
  switzerland: "ch", "瑞士": "ch",
  sweden: "se", "瑞典": "se",
  norway: "no", "挪威": "no",
  finland: "fi", "芬兰": "fi",
  denmark: "dk", "丹麦": "dk",
  poland: "pl", "波兰": "pl",
  spain: "es", "西班牙": "es",
  portugal: "pt", "葡萄牙": "pt",
  italy: "it", "意大利": "it",
  greece: "gr", "希腊": "gr",
  ireland: "ie", "爱尔兰": "ie",
  austria: "at", "奥地利": "at",
  belgium: "be", "比利时": "be",
};

/** Normalize a configured region value into a lowercase ISO code when known. */
export function normalizeRegionCode(region: string | null | undefined): string | undefined {
  if (!region) return undefined;
  const trimmed = region.trim();
  if (!trimmed) return undefined;
  const lowered = trimmed.toLowerCase().replace(/[_\s]+/g, " ");
  const alias = REGION_ALIASES[lowered] ?? REGION_ALIASES[lowered.replace(/\s+/g, "")];
  if (alias) return alias;
  const code = lowered.replace(/\s+/g, "-");
  if (/^[a-z]{2}$/.test(code) && FLAGS[code]) return code;
  return undefined;
}

export function countryName(region: string | null | undefined, locale: string): string | undefined {
  const code = normalizeRegionCode(region);
  if (!code) return undefined;
  const names = COUNTRIES[code];
  if (!names) return code.toUpperCase();
  return locale.toLowerCase().startsWith("zh") ? names.zh : names.en;
}

export function regionDisplay(
  region: string | null | undefined,
  locale: string,
): { name: string; code?: string } {
  const code = normalizeRegionCode(region);
  const name = countryName(region, locale);
  if (name && code) return { name, code: code.toUpperCase() };
  if (region?.trim()) return { name: region.trim() };
  return { name: "" };
}

export function CountryFlag({
  region,
  size = "md",
}: {
  region: string | null | undefined;
  size?: "sm" | "md" | "lg";
}) {
  const code = normalizeRegionCode(region);
  const url = code ? FLAGS[code] : undefined;
  if (!url) {
    return (
      <span className={`country-flag country-flag-fallback country-flag-${size}`} aria-hidden="true">
        <Globe2 size={size === "lg" ? 28 : size === "md" ? 20 : 14} />
      </span>
    );
  }
  return (
    <img
      className={`country-flag country-flag-${size}`}
      src={url}
      alt=""
      loading="lazy"
      draggable={false}
    />
  );
}
