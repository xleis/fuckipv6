import type { ActivityEntry } from "../../contracts/typescript/node-contract-v1";

/**
 * The coordinator and node write audit summaries as short English sentences.
 * Keep the wire values stable and localize the display text at the WebUI
 * boundary so old snapshots and new nodes both render consistently.
 */
const ACTIVITY_SUMMARY_ZH: Record<string, string> = {
  "coordinator term admitted": "协调任期已获准",
  "coordinator term rejected": "协调任期被拒绝",
  "coordinator election proposal accepted": "协调节点选举提案已接受",
  "coordinator election proposal rejected": "协调节点选举提案被拒绝",
  "coordinator election vote accepted": "协调节点选举投票已接受",
  "coordinator election vote rejected": "协调节点选举投票被拒绝",
  "coordinator election reached a strict majority": "协调节点选举已达到严格多数",
  "coordinator election timed out": "协调节点选举已超时",
  "coordinator election timed out without a strict majority":
    "协调节点选举超时且未达到严格多数",
  "coordinator election timeout rejected": "协调节点选举超时请求被拒绝",
  "coordinator term lease renewed": "协调任期租约已续期",
  "coordinator term lease renewal rejected": "协调任期租约续期被拒绝",
  "coordinator governance write rejected": "协调治理写入被拒绝",
  "coordinator recovery validation rejected": "协调节点恢复验证被拒绝",
  "coordinator recovery validated without restoring governance write authority":
    "协调节点恢复已验证，未恢复治理写入权限",
  "coordinator candidate configuration updated": "协调节点候选配置已更新",
  "coordinator candidate configuration rejected": "协调节点候选配置被拒绝",
  "coordinator candidate configuration updated under term authority":
    "已根据任期授权更新协调节点候选配置",
  "coordinator candidate configuration update rejected":
    "协调节点候选配置更新被拒绝",
  "coordinator candidate declaration published": "协调节点候选声明已发布",
  "coordinator candidate declaration rejected": "协调节点候选声明被拒绝",
  "network has no authoritative term yet; recovery stays read-only and the data plane is allowed":
    "网络尚无权威任期；恢复过程保持只读，数据面允许运行",
  "emergency runtime Leader revoked after authoritative term handoff":
    "权威任期交接后已撤销紧急运行时领导者",
  "bounded emergency runtime Leader issued": "已颁发有期限的紧急运行时领导者权限",
  "emergency runtime Leader issuance rejected":
    "紧急运行时领导者权限颁发被拒绝",
  "bounded emergency runtime Leader renewed": "有期限的紧急运行时领导者权限已续期",
  "emergency runtime Leader renewal rejected":
    "紧急运行时领导者权限续期被拒绝",
  "emergency runtime Leader revoked after candidate recovery":
    "候选节点恢复后已撤销紧急运行时领导者",
  "bounded emergency runtime Leader revoked": "有期限的紧急运行时领导者权限已撤销",
  "emergency runtime Leader revoked by presence reconciliation":
    "在线状态核对后已撤销紧急运行时领导者",
  "governance mutation rejected during emergency runtime authority":
    "紧急运行时权限期间已拒绝治理变更",

  "member lifecycle changed": "成员状态已变更",
  "member lifecycle denied": "成员状态变更被拒绝",
  "member lifecycle failed": "成员状态变更失败",

  "admin recovery request submitted": "管理员恢复请求已提交",
  "admin recovery executed": "管理员恢复已执行",
  "admin recovery request revoked": "管理员恢复请求已撤销",
  "old recovery-era sessions, invitations and join requests invalidated":
    "旧的恢复期会话、邀请和加入申请已失效",
  "admin recovery execution denied": "管理员恢复执行被拒绝",
  "admin recovery rollback failed": "管理员恢复回滚失败",

  "exit contribution request expired": "出口贡献请求已过期",
  "exit contribution request superseded": "出口贡献请求已被替代",
  "exit contribution request submitted": "出口贡献请求已提交",
  "exit contribution request reviewed": "出口贡献请求已审核",
  "exit contribution request withdrawn": "出口贡献请求已撤回",

  "network group catalog updated": "网络分组目录已更新",

  "Traffic was stopped because its selected route failed":
    "所选路由失败，流量已停止",
  "Traffic used an explicitly confirmed direct fallback":
    "流量已使用明确确认的直连回退",

  "Only the share owner may enable File": "只有共享所有者可以启用文件共享",
  "File capability configuration was invalid": "文件共享能力配置无效",
  "File share root could not be enabled": "文件共享根目录启用失败",
  "Stale File staging could not be cleaned": "过期文件暂存数据清理失败",
  "File capability enabled": "文件共享能力已启用",
  "Only the share owner may disable File": "只有共享所有者可以停用文件共享",
  "File capability disabled": "文件共享能力已停用",
  "File share configuration previewed": "文件共享配置已预览",
  "File share enable failed": "文件共享启用失败",
  "File share configuration could not be persisted": "文件共享配置保存失败",
  "File share configuration audit failed": "文件共享配置审计失败",
  "File share disable failed": "文件共享停用失败",
  "File share disable could not be persisted": "文件共享停用配置保存失败",
  "File configuration change prepared": "文件配置变更已准备",
  "Persisted File capability is unavailable": "已保存的文件共享能力不可用",
  "Persisted File capability restored": "已保存的文件共享能力已恢复",

  "节点命令执行成功": "节点命令执行成功",
  "节点命令执行失败": "节点命令执行失败",
  "节点命令授权被拒绝": "节点命令授权被拒绝",
  "网络安全 ACL 已更新": "网络安全访问控制已更新",
  "节点本地访问限制已更新": "节点本地访问限制已更新",
  "File 传输因授权撤销而终止": "文件传输因授权撤销而终止",
  "File 传输已取消": "文件传输已取消",
  "File 传输异常中断": "文件传输异常中断",
  "Relay 使用方已切换到新的中继会话": "中继使用方已切换到新的中继会话",
};

const OWNER_SECURITY_METHOD_ZH: Record<string, string> = {
  GET: "读取",
  HEAD: "检查",
  POST: "提交",
  PUT: "更新",
  PATCH: "修改",
  DELETE: "删除",
  OPTIONS: "查询选项",
};

function localizeActivitySummary(
  summary: string,
  locale: Locale,
): string | null {
  if (locale !== "zh-CN") return summary || null;

  const exact = ACTIVITY_SUMMARY_ZH[summary];
  if (exact) return exact;

  const networkProfile = summary.match(/^Network \[(.*)\] public profile updated$/);
  if (networkProfile) return `网络 [${networkProfile[1]}] 的公开资料已更新`;

  const networkCreated = summary.match(/^Network \[(.*)\] created$/);
  if (networkCreated) return `网络 [${networkCreated[1]}] 已创建`;

  const ownerSecurity = summary.match(/^Owner security request (\S+) (.+)$/);
  if (ownerSecurity) {
    const method =
      OWNER_SECURITY_METHOD_ZH[ownerSecurity[1].toUpperCase()] ?? "执行";
    return `所有者安全请求：${method} ${ownerSecurity[2]}`;
  }

  // Node command batching uses a dynamic suffix after a localized prefix.
  const batch = summary.match(
    /^成员治理批量执行完成（成功 (\d+)，跳过 (\d+)，失败 (\d+)）$/,
  );
  if (batch) {
    return `成员治理批量执行完成（成功 ${batch[1]}，跳过 ${batch[2]}，失败 ${batch[3]}）`;
  }

  const normalized = summary
    .replace(/\bFile\b/g, "文件")
    .replace(/\bRelay\b/g, "中继")
    .replace(/\bACL\b/g, "访问控制")
    .replace(/\bPeer\b/g, "对等节点")
    .replace(/\bTUN\b/g, "虚拟网卡");
  if (/[\u3400-\u9fff]/.test(normalized)) return normalized;

  return null;
}

/** Display text for an activity row summary; null means fall back to the action. */
export function activitySummaryLabel(
  entry: Pick<ActivityEntry, "action" | "summary">,
  locale: Locale,
): string | null {
  const summary = entry.summary?.trim() ?? "";
  if (!summary) return null;
  return localizeActivitySummary(summary, locale);
}

/** Display text for an activity action when no i18n entry exists. */
export function activityActionFallback(action: string, locale: Locale): string {
  return locale === "zh-CN" ? "其他操作" : action;
}
