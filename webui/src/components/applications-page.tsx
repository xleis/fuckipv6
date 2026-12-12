import { ChevronRight, FolderOpen, Globe2, MessageCircle } from "lucide-react";
import { t } from "../i18n";

const applications = [
  { id: "exit_node", icon: Globe2, description: "applications.internet.description" },
  { id: "message", icon: MessageCircle, description: "applications.messages.description" },
  { id: "files", icon: FolderOpen, description: "applications.files.description" },
] as const;

export function ApplicationsPage({
  locale, availablePages, checkingMessages, onOpen,
}: {
  locale: Locale;
  availablePages: ReadonlySet<string>;
  checkingMessages: boolean;
  onOpen(id: string): void;
}) {
  return (
    <section className="applications-workspace" aria-label={t(locale, "nav.applications")}>
      <p className="workspace-intro">{t(locale, "applications.description")}</p>
      <ul className="application-list">
        {applications.map(({ id, icon: Icon, description }) => {
          const available = availablePages.has(id);
          const content = (
            <>
              <span className="application-icon"><Icon size={20} aria-hidden="true" /></span>
              <span className="application-copy">
                <strong>{t(locale, `nav.${id}`)}</strong>
                <span>{t(locale, description)}</span>
              </span>
              {available ? <ChevronRight size={17} aria-hidden="true" /> : (
                <span className="application-availability">
                  {t(locale, id === "message" && checkingMessages ? "applications.checking" : "applications.unavailable")}
                </span>
              )}
            </>
          );
          return (
            <li key={id}>
              {available ? <button type="button" className="application-row" onClick={() => onOpen(id)}>{content}</button>
                : <div className="application-row">{content}</div>}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
