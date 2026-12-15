import io, sys

def rw(path, fn):
    s = open(path, encoding="utf-8").read()
    out = fn(s)
    open(path, "w", encoding="utf-8").write(out)

# ---------- styles.css ----------
def styles(s):
    start = s.index(".activity-intro {")
    end = s.index(".capability-grid {")
    new = open(".activity-block.css", encoding="utf-8").read()
    return s[:start] + new + "\n" + s[end:]
rw("webui/src/styles.css", styles)

# ---------- App.tsx ----------
def app(s):
    old = """        <main className="workspace" id="page-content" tabIndex={-1}>
          {activePage ? ("""
    new = """        <main
          className="workspace"
          id="page-content"
          data-page={activePage?.id}
          tabIndex={-1}
        >
          {activePage ? ("""
    assert s.count(old) == 1, s.count(old)
    return s.replace(old, new)
rw("webui/src/App.tsx", app)

# ---------- page-content.tsx ----------
def pc(s):
    # 1) 时间格式化：中文写法 + 日期/时刻拆分
    old_fmt = '''const activityTimeFormatters = new Map<Locale, Intl.DateTimeFormat>();

function formatActivityTime(locale: Locale, unixMs: number): string {
  let formatter = activityTimeFormatters.get(locale);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat(locale, {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    });
    activityTimeFormatters.set(locale, formatter);
  }
  return formatter.format(new Date(unixMs));
}'''
    new_fmt = '''// 中文界面统一写成「2026年12月15日 10:47:17」；其它语言交给 Intl 输出本地格式。
// 日期与时刻分开返回，表格里分行排列，窄列也不会把整串时间挤成一团。
const activityDateFormatters = new Map<Locale, Intl.DateTimeFormat>();
const activityClockFormatters = new Map<Locale, Intl.DateTimeFormat>();

function pair(value: number): string {
  return String(value).padStart(2, "0");
}

function activityTimeParts(
  locale: Locale,
  unixMs: number,
): { date: string; clock: string } {
  const moment = new Date(unixMs);
  if (locale === "zh-CN") {
    return {
      date: `${moment.getFullYear()}年${pair(moment.getMonth() + 1)}月${pair(moment.getDate())}日`,
      clock: `${pair(moment.getHours())}:${pair(moment.getMinutes())}:${pair(moment.getSeconds())}`,
    };
  }
  let dateFormatter = activityDateFormatters.get(locale);
  if (!dateFormatter) {
    dateFormatter = new Intl.DateTimeFormat(locale, {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    });
    activityDateFormatters.set(locale, dateFormatter);
  }
  let clockFormatter = activityClockFormatters.get(locale);
  if (!clockFormatter) {
    clockFormatter = new Intl.DateTimeFormat(locale, {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    });
    activityClockFormatters.set(locale, clockFormatter);
  }
  return {
    date: dateFormatter.format(moment),
    clock: clockFormatter.format(moment),
  };
}

function formatActivityTime(locale: Locale, unixMs: number): string {
  const parts = activityTimeParts(locale, unixMs);
  return `${parts.date} ${parts.clock}`;
}'''
    assert s.count(old_fmt) == 1
    s = s.replace(old_fmt, new_fmt)

    # 2) 删除 intro 区块
    old_intro = '''    <div className="page-stack activity-page">
      <section
        className="activity-intro"
        aria-label={label(locale, "activity.filters")}
      >
        <div>
          <h2>{label(locale, "activity.filters")}</h2>
          <p>{label(locale, "activity.description")}</p>
        </div>
      </section>

      <div className="metric-grid activity-metrics">'''
    new_intro = '''    <div className="page-stack activity-page">
      <div className="metric-grid activity-metrics">'''
    assert s.count(old_intro) == 1
    s = s.replace(old_intro, new_intro)

    # 3) 行内先算时间片段
    old_map = "                  const category = activityCategory(entry);"
    new_map = """                  const category = activityCategory(entry);
                  const timeParts = activityTimeParts(
                    locale,
                    entry.occurred_at_unix_ms,
                  );"""
    assert s.count(old_map) == 1
    s = s.replace(old_map, new_map)

    # 4) 时间单元格两行显示
    old_td = '''                      <td
                        className="activity-cell-time"
                        data-label={label(locale, "activity.field.time")}
                      >
                        <time
                          dateTime={new Date(
                            entry.occurred_at_unix_ms,
                          ).toISOString()}
                        >
                          {formatActivityTime(
                            locale,
                            entry.occurred_at_unix_ms,
                          )}
                        </time>
                      </td>'''
    new_td = '''                      <td
                        className="activity-cell-time"
                        data-label={label(locale, "activity.field.time")}
                      >
                        <time
                          className="activity-time"
                          dateTime={new Date(
                            entry.occurred_at_unix_ms,
                          ).toISOString()}
                          title={`${timeParts.date} ${timeParts.clock}`}
                        >
                          <span className="activity-time-date">
                            {timeParts.date}
                          </span>
                          <span className="activity-time-clock">
                            {timeParts.clock}
                          </span>
                        </time>
                      </td>'''
    assert s.count(old_td) == 1
    s = s.replace(old_td, new_td)

    # 5) 活动页去掉可视标题，只留读屏标题
    old_branch = "  if (page.id === \"networks\") {"
    new_branch = '''  if (page.id === "activity") {
    // 活动页把首屏高度全部留给事件表：标题只保留给读屏，画面上不再占一行。
    return (
      <section
        className="page-content page-content-activity"
        aria-labelledby="page-title"
      >
        <h1 className="sr-only" id="page-title">
          {label(locale, page.title_key)}
        </h1>
        {props.pageStatus}
        {content}
        {props.footer}
      </section>
    );
  }
  if (page.id === "networks") {'''
    assert s.count(old_branch) == 1
    s = s.replace(old_branch, new_branch)
    return s
rw("webui/src/components/page-content.tsx", pc)
print("ported")
