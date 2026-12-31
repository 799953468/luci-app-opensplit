import { Button, Chip, Description, FieldError, Input, Label } from "@heroui/react";
import { Plus, X } from "lucide-react";
import { useId, useState } from "react";
import { useI18n } from "../i18n";

export interface TagListEditorProps {
  label: string;
  description?: string;
  values: string[];
  onChange: (next: string[]) => void;
  placeholder?: string;
  suggestions?: string[];
  validateItem?: (value: string) => string | null;
  errorMessage?: string | null;
  mono?: boolean;
  isRequired?: boolean;
  isDisabled?: boolean;
}

export function TagListEditor({
  label,
  description,
  values,
  onChange,
  placeholder,
  suggestions = [],
  validateItem,
  errorMessage,
  mono = true,
  isRequired = false,
  isDisabled = false,
}: TagListEditorProps) {
  const { t } = useI18n();
  const inputId = useId();
  const descId = useId();
  const errId = useId();
  const [draft, setDraft] = useState("");
  const [itemError, setItemError] = useState<string | null>(null);

  const activeError = itemError || errorMessage || null;

  const addValue = (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    if (validateItem) {
      const err = validateItem(trimmed);
      if (err) {
        setItemError(err);
        return;
      }
    }
    setItemError(null);
    if (!values.includes(trimmed)) {
      onChange([...values, trimmed]);
    }
    setDraft("");
  };

  const removeValue = (target: string) => {
    onChange(values.filter((v) => v !== target));
  };

  const remainingSuggestions = suggestions.filter((s) => !values.includes(s));

  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center gap-1">
        <Label htmlFor={inputId} className="text-sm font-medium text-foreground">
          {label}
          {isRequired ? (
            <span aria-hidden="true" className="ms-0.5 text-danger">
              *
            </span>
          ) : null}
        </Label>
      </div>

      {description ? (
        <Description id={descId} className="text-xs leading-relaxed text-muted">
          {description}
        </Description>
      ) : null}

      <div className="flex items-center gap-2">
        <Input
          id={inputId}
          value={draft}
          disabled={isDisabled}
          aria-describedby={
            [description ? descId : null, activeError ? errId : null]
              .filter(Boolean)
              .join(" ") || undefined
          }
          aria-invalid={activeError ? true : undefined}
          placeholder={placeholder || t("Add entry and press Enter")}
          autoCorrect="off"
          autoCapitalize="none"
          spellCheck={false}
          className={`flex-1 ${mono ? "os-mono text-sm" : "text-sm"}`}
          onChange={(e) => {
            setDraft(e.target.value);
            if (itemError) setItemError(null);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.nativeEvent.isComposing) {
              e.preventDefault();
              addValue(draft);
            }
          }}
        />
        <Button
          type="button"
          size="sm"
          variant="secondary"
          isDisabled={isDisabled || !draft.trim()}
          onPress={() => addValue(draft)}
          className="shrink-0"
        >
          <Plus aria-hidden="true" className="size-4" />
          {t("Add")}
        </Button>
      </div>

      {activeError ? (
        <FieldError id={errId} className="text-xs text-danger">
          {activeError}
        </FieldError>
      ) : null}

      {values.length > 0 ? (
        <div className="flex flex-wrap gap-1.5 pt-1">
          {values.map((item) => (
            <Chip
              key={item}
              size="sm"
              variant="secondary"
              className={`gap-1 pe-1 ${mono ? "os-mono" : ""}`}
            >
              <Chip.Label className="max-w-[260px] truncate">{item}</Chip.Label>
              <button
                type="button"
                disabled={isDisabled}
                aria-label={`${t("Delete")} ${item}`}
                onClick={() => removeValue(item)}
                className="inline-flex size-4 items-center justify-center rounded-full text-muted transition-colors hover:bg-danger/15 hover:text-danger focus-visible:outline-2 focus-visible:outline-accent disabled:opacity-50"
              >
                <X aria-hidden="true" className="size-3" />
              </button>
            </Chip>
          ))}
        </div>
      ) : null}

      {remainingSuggestions.length > 0 && !isDisabled ? (
        <div className="flex flex-wrap items-center gap-1.5 pt-1">
          <span className="text-xs text-muted">{t("Quick suggestions")}:</span>
          {remainingSuggestions.slice(0, 8).map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => addValue(s)}
              className={`inline-flex items-center gap-1 rounded-md border border-dashed border-border bg-surface-secondary/60 px-2 py-0.5 text-xs text-muted transition-colors hover:border-accent/60 hover:text-foreground focus-visible:outline-2 focus-visible:outline-accent ${mono ? "os-mono" : ""}`}
            >
              <Plus aria-hidden="true" className="size-3" />
              {s}
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}
