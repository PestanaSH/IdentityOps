"use client";

import { useEffect, useId, useRef, useState, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import { cn } from "./cn";

const control =
  "block w-full rounded-md border border-slate-300 bg-white px-3 text-sm text-slate-900 shadow-sm placeholder:text-slate-400 focus:border-accent-600 focus:outline-none focus:ring-2 focus:ring-accent-600/30 disabled:bg-slate-100 disabled:text-slate-500 aria-[invalid=true]:border-rose-500";

export function FieldShell({ id, label, hint, error, children, className, hideLabel }: { id: string; label: ReactNode; hint?: ReactNode; error?: string | null; children: ReactNode; className?: string; hideLabel?: boolean }) {
  return (
    <div className={className}>
      <label htmlFor={id} className={cn("mb-1 block text-xs font-medium text-slate-700", hideLabel && "sr-only")}>
        {label}
      </label>
      {children}
      {hint && !error ? (
        <p id={`${id}-hint`} className="mt-1 text-xs text-slate-500">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={`${id}-error`} className="mt-1 text-xs font-medium text-rose-700">
          {error}
        </p>
      ) : null}
    </div>
  );
}

type TextFieldProps = InputHTMLAttributes<HTMLInputElement> & { label: ReactNode; hint?: ReactNode; error?: string | null; containerClassName?: string };

export function TextField({ label, hint, error, containerClassName, className, id: idProp, ...rest }: TextFieldProps) {
  const auto = useId();
  const id = idProp ?? auto;
  return (
    <FieldShell id={id} label={label} hint={hint} error={error} className={containerClassName}>
      <input
        id={id}
        className={cn(control, "h-10", className)}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined}
        {...rest}
      />
    </FieldShell>
  );
}

type TextAreaProps = TextareaHTMLAttributes<HTMLTextAreaElement> & { label: ReactNode; hint?: ReactNode; error?: string | null; containerClassName?: string };

export function TextArea({ label, hint, error, containerClassName, className, id: idProp, ...rest }: TextAreaProps) {
  const auto = useId();
  const id = idProp ?? auto;
  return (
    <FieldShell id={id} label={label} hint={hint} error={error} className={containerClassName}>
      <textarea
        id={id}
        className={cn(control, "min-h-24 py-2", className)}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined}
        {...rest}
      />
    </FieldShell>
  );
}

export interface Option {
  value: string;
  label: string;
}

type SelectProps = Omit<SelectHTMLAttributes<HTMLSelectElement>, "onChange"> & {
  label: ReactNode;
  options: Option[];
  value: string;
  onChange: (value: string) => void;
  /** Label of the empty option ("All"); omit to require a value. */
  placeholder?: string;
  containerClassName?: string;
  hideLabel?: boolean;
  error?: string | null;
};

export function Select({ label, options, value, onChange, placeholder, containerClassName, className, hideLabel, error, id: idProp, ...rest }: SelectProps) {
  const auto = useId();
  const id = idProp ?? auto;
  return (
    <FieldShell id={id} label={label} className={containerClassName} hideLabel={hideLabel} error={error}>
      <select id={id} className={cn(control, "h-9 pr-8", className)} value={value} onChange={(e) => onChange(e.target.value)} aria-invalid={error ? true : undefined} {...rest}>
        {placeholder !== undefined ? <option value="">{placeholder}</option> : null}
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </FieldShell>
  );
}

/** Checkbox dropdown for multi-value filters. Closes on Escape or outside click. */
export function MultiSelect({ label, options, value, onChange, className, renderOption }: { label: string; options: Option[]; value: string[]; onChange: (value: string[]) => void; className?: string; renderOption?: (o: Option) => ReactNode }) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const panelId = useId();
  const labelId = useId();

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const summary =
    value.length === 0 ? "All" : value.length === 1 ? (options.find((o) => o.value === value[0])?.label ?? value[0]) : `${value.length} selected`;

  const toggle = (v: string) => onChange(value.includes(v) ? value.filter((x) => x !== v) : [...value, v]);

  return (
    <div ref={rootRef} className={cn("relative", className)}>
      <span id={labelId} className="mb-1 block text-xs font-medium text-slate-700">
        {label}
      </span>
      <button
        ref={buttonRef}
        type="button"
        aria-haspopup="true"
        aria-expanded={open}
        aria-controls={panelId}
        aria-labelledby={`${labelId} ${panelId}-summary`}
        onClick={() => setOpen((o) => !o)}
        className={cn(control, "flex h-9 items-center justify-between gap-2 text-left", value.length > 0 && "border-accent-500")}
      >
        <span id={`${panelId}-summary`} className="truncate">
          {summary}
        </span>
        <svg aria-hidden="true" viewBox="0 0 16 16" className="h-4 w-4 shrink-0 text-slate-500" fill="none" stroke="currentColor" strokeWidth="1.5">
          <path d="m4 6 4 4 4-4" />
        </svg>
      </button>
      {open ? (
        <div id={panelId} className="absolute z-30 mt-1 min-w-full rounded-md border border-slate-200 bg-white p-1 shadow-lg">
          <fieldset>
            <legend className="sr-only">{label}</legend>
            {options.map((o) => (
              <label key={o.value} className="flex cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-sm whitespace-nowrap text-slate-800 hover:bg-slate-50">
                <input type="checkbox" className="h-4 w-4 rounded border-slate-300 accent-accent-600" checked={value.includes(o.value)} onChange={() => toggle(o.value)} />
                {renderOption ? renderOption(o) : o.label}
              </label>
            ))}
          </fieldset>
          {value.length > 0 ? (
            <button type="button" className="mt-1 w-full rounded px-2 py-1 text-left text-xs font-medium text-accent-700 hover:bg-accent-50" onClick={() => onChange([])}>
              Clear selection
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

/** Search box that commits on Enter, on clear, or after a short pause. */
export function SearchInput({ label, value, onChange, placeholder, className, delay = 350 }: { label: string; value: string; onChange: (v: string) => void; placeholder?: string; className?: string; delay?: number }) {
  const [draft, setDraft] = useState(value);
  const [synced, setSynced] = useState(value);
  const id = useId();
  if (value !== synced) {
    // External value changed (e.g. "Clear filters"): adopt it.
    setSynced(value);
    setDraft(value);
  }
  const onChangeRef = useRef(onChange);
  useEffect(() => {
    onChangeRef.current = onChange;
  });
  useEffect(() => {
    if (draft === value) return;
    const t = setTimeout(() => onChangeRef.current(draft.trim()), delay);
    return () => clearTimeout(t);
  }, [draft, value, delay]);

  return (
    <div className={className}>
      <label htmlFor={id} className="mb-1 block text-xs font-medium text-slate-700">
        {label}
      </label>
      <div className="relative">
        <svg aria-hidden="true" viewBox="0 0 16 16" className="pointer-events-none absolute top-1/2 left-2.5 h-4 w-4 -translate-y-1/2 text-slate-400" fill="none" stroke="currentColor" strokeWidth="1.5">
          <circle cx="7" cy="7" r="4.5" />
          <path d="m10.5 10.5 3 3" strokeLinecap="round" />
        </svg>
        <input
          id={id}
          type="search"
          maxLength={200}
          value={draft}
          placeholder={placeholder}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") onChange(draft.trim());
          }}
          className={cn(control, "h-9 pl-8")}
        />
      </div>
    </div>
  );
}

/** Horizontal container for filters, placed above lists. */
export function FilterBar({ children, onReset, activeCount = 0 }: { children: ReactNode; onReset?: () => void; activeCount?: number }) {
  return (
    <div role="search" className="mb-4 rounded-lg border border-slate-200 bg-white p-3 shadow-sm">
      <div className="grid grid-cols-1 items-end gap-3 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6">
        {children}
        {onReset ? (
          <div className="flex items-end">
            <button
              type="button"
              onClick={onReset}
              disabled={activeCount === 0}
              className="h-9 rounded-md px-3 text-sm font-medium text-accent-700 hover:bg-accent-50 disabled:cursor-not-allowed disabled:text-slate-400 disabled:hover:bg-transparent"
            >
              Clear filters{activeCount > 0 ? ` (${activeCount})` : ""}
            </button>
          </div>
        ) : null}
      </div>
    </div>
  );
}
