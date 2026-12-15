import { useId, useState, type ReactNode } from "react";
import { Select } from "./select";
import { i18n, label } from "../contract/invariants";
import { tr } from "../i18n";

export type FormOption = { value: string; text: string };

const reasonKeys = {
  join: ["connect_devices", "join_team", "access_resources"],
  membership: ["user_request", "device_retired", "maintenance"],
  review: ["explain_purpose", "identify_device", "confirm_rules"],
} as const;

export function ReasonSelect({ name, locale, kind, value, onChange, disabled, required }: {
  name: string;
  locale: Locale;
  kind: keyof typeof reasonKeys;
  value: string;
  onChange(value: string): void;
  disabled?: boolean;
  required?: boolean;
}) {
  const helpId = useId();
  const maxLength = kind === "join" ? 1000 : kind === "review" ? 500 : 512;
  return (
    <div className="preset-field form-field">
      <span>{name}</span>
      <ValueSelect name={name} value={value} disabled={disabled} onChange={onChange} describedBy={kind === "join" ? helpId : undefined} options={[
        { value: "", text: label(locale, required ? "form.choose" : "common.none") },
        ...reasonKeys[kind].map((key) => label(locale, `form.reason.${key}`)).map((text) => ({ text, value: text })),
      ]} />
      <AdvancedFields locale={locale} title={label(locale, "form.custom_text")}>
        <input aria-label={`${name} (${label(locale, "form.custom_text")})`} value={value}
          maxLength={maxLength} aria-describedby={kind === "join" ? helpId : undefined}
          disabled={disabled} autoComplete="off" onChange={(event) => onChange(event.currentTarget.value)} />
      </AdvancedFields>
      {kind === "join" ? <small id={helpId} className="field-help" data-character-count={[...value].length}>
        {label(locale, "join_requests.reason_input_help")} ·{" "}
        {tr(locale, "join_requests.reason_input_counter", { count: [...value].length, max: maxLength })}
      </small> : null}
    </div>
  );
}

export function ValueSelect({ id, name, value, options, onChange, disabled, describedBy }: {
  id?: string;
  name?: string;
  value: string;
  options: readonly FormOption[];
  onChange(value: string): void;
  disabled?: boolean;
  describedBy?: string;
}) {
  return (
    <Select id={id} aria-label={name} aria-describedby={describedBy} value={value} disabled={disabled}
      onChange={(event) => onChange(event.currentTarget.value)}>
      {!options.some((option) => option.value === value) ? (
        <option value={value}>{value || "-"}</option>
      ) : null}
      {options.map((option) => <option key={option.value} value={option.value}>{option.text}</option>)}
    </Select>
  );
}

export function ValueChecks({ name, options, selected, onChange, disabled }: {
  name: string;
  options: readonly FormOption[];
  selected: readonly string[];
  onChange(selected: string[]): void;
  disabled?: boolean;
}) {
  const choices = [...options, ...selected.filter((value) =>
    !options.some((option) => option.value === value),
  ).map((value) => ({ value, text: value }))];
  return (
    <fieldset className="invitation-capability-fields" disabled={disabled}>
      <legend>{name}</legend>
      {choices.map(({ value, text }) => (
        <label className="check-field" key={value}>
          <input type="checkbox" checked={selected.includes(value)} onChange={(event) =>
            onChange(event.currentTarget.checked ? [...selected, value] : selected.filter((entry) => entry !== value))} />
          <span>{text}</span>
        </label>
      ))}
    </fieldset>
  );
}

export function AdvancedFields({ locale, children, title }: {
  locale: Locale;
  children: ReactNode;
  title?: string;
}) {
  return (
    <div className="advanced-fields precision-fields">
      <div className="advanced-fields-heading">
        {title ?? label(locale, "common.advanced_options")}
      </div>
      {children}
    </div>
  );
}

export function numericOptions(locale: Locale, values: readonly number[]): FormOption[] {
  return values.map((value) => ({ value: String(value), text: i18n().formatInteger(locale, value) }));
}

export const COMMON_PORTS = [22, 53, 80, 443, 3000, 51820, 8080, 8443] as const;

export function PresetNumber({ id, name, locale, value, options, onChange, min, max, disabled }: {
  id?: string;
  name: string;
  locale: Locale;
  value: string;
  options: readonly FormOption[];
  onChange(value: string): void;
  min?: number;
  max?: number;
  disabled?: boolean;
}) {
  const inputId = useId();
  return (
    <div className="preset-field">
      <ValueSelect id={id} name={name} value={value} options={options} disabled={disabled} onChange={onChange} />
      <AdvancedFields locale={locale} title={label(locale, "form.exact_value")}>
        <label className="form-field" htmlFor={inputId}>
          <span>{`${name} (${label(locale, "form.exact_value")})`}</span>
          <input id={inputId} type="number" min={min} max={max} value={value} disabled={disabled}
            onChange={(event) => onChange(event.currentTarget.value)} />
        </label>
      </AdvancedFields>
    </div>
  );
}

const rangeHours = { "1h": 1, "24h": 24, "7d": 168, "30d": 720 } as const;

function localDateTime(timestamp: number): string {
  const offset = new Date(timestamp).getTimezoneOffset() * 60_000;
  return new Date(timestamp - offset).toISOString().slice(0, 16);
}

export function DateRangeFields({ locale, from, to, fromLabel, toLabel, onChange, disabled }: {
  locale: Locale;
  from: string;
  to: string;
  fromLabel: string;
  toLabel: string;
  onChange(from: string, to: string): void;
  disabled?: boolean;
}) {
  const [preset, setPreset] = useState<{ id: string; from: string }>();
  const selected = !from && !to ? "" : !to && preset?.from === from ? preset.id : "custom";
  const name = label(locale, "form.time_range");
  return (
    <div className="preset-field">
      <label className="form-field">
        <span>{name}</span>
        <ValueSelect name={name} disabled={disabled} value={selected} options={[
          { value: "", text: label(locale, "activity.filter.all") },
          ...Object.keys(rangeHours).map((id) => ({ value: id, text: label(locale, `form.range.${id}`) })),
          ...(selected === "custom" ? [{ value: "custom", text: label(locale, "form.custom_range") }] : []),
        ]} onChange={(value) => {
          if (value === "custom") return;
          const hours = rangeHours[value as keyof typeof rangeHours];
          const start = hours ? localDateTime(Date.now() - hours * 3_600_000) : "";
          setPreset({ id: value, from: start });
          onChange(start, "");
        }} />
      </label>
      <AdvancedFields locale={locale} title={label(locale, "form.custom_range")}>
        <div className="form-grid cols-2">
          <label className="form-field"><span>{fromLabel}</span>
            <input aria-label={fromLabel} type="datetime-local" value={from} disabled={disabled}
              onChange={(event) => onChange(event.currentTarget.value, to)} />
          </label>
          <label className="form-field"><span>{toLabel}</span>
            <input aria-label={toLabel} type="datetime-local" value={to} disabled={disabled}
              onChange={(event) => onChange(from, event.currentTarget.value)} />
          </label>
        </div>
      </AdvancedFields>
    </div>
  );
}
