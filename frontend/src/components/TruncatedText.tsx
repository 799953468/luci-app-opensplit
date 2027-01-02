import { Tooltip } from "@heroui/react";
import {
  type ReactNode,
  type RefCallback,
  useCallback,
  useEffect,
  useLayoutEffect,
  useState,
} from "react";

const TOOLTIP_OPEN_DELAY_MS = 150;
const TOOLTIP_CLOSE_DELAY_MS = 120;

const DEFAULT_TOOLTIP_CONTENT_CLASS =
  "os-table-tooltip z-[100005] max-w-sm rounded-lg border border-border bg-overlay px-2.5 py-1.5 text-xs leading-relaxed text-overlay-foreground shadow-md";

export type TooltipPlacement = "top" | "bottom" | "left" | "right";

export function useIsElementOverflowing(
  watchKey: string,
  skipMeasurement = false,
): {
  ref: RefCallback<HTMLElement>;
  isOverflowing: boolean;
  checkOverflow: () => void;
} {
  const [element, setElement] = useState<HTMLElement | null>(null);
  const [isOverflowing, setIsOverflowing] = useState(false);

  const ref = useCallback<RefCallback<HTMLElement>>((node) => {
    setElement(node);
  }, []);

  const checkOverflow = useCallback(() => {
    if (skipMeasurement) {
      return;
    }
    if (!element) {
      return;
    }
    const visibleWidth = Math.ceil(element.getBoundingClientRect().width);
    const overflowing = visibleWidth > 0 && element.scrollWidth > visibleWidth;
    setIsOverflowing((prev) => {
      if (prev === overflowing) {
        return prev;
      }
      return overflowing;
    });
  }, [element, skipMeasurement]);

  useLayoutEffect(() => {
    if (skipMeasurement) {
      setIsOverflowing(false);
      return;
    }
    checkOverflow();
  }, [checkOverflow, skipMeasurement, watchKey]);

  useEffect(() => {
    if (skipMeasurement || !element) {
      return;
    }

    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      resizeObserver = new ResizeObserver(() => {
        checkOverflow();
      });
      resizeObserver.observe(element);
    }

    let cancelled = false;
    if (typeof document !== "undefined" && document.fonts?.ready) {
      void document.fonts.ready.then(() => {
        if (!cancelled) {
          checkOverflow();
        }
      });
    }

    return () => {
      cancelled = true;
      if (resizeObserver) {
        resizeObserver.disconnect();
      }
    };
  }, [checkOverflow, element, skipMeasurement, watchKey]);

  return { ref, isOverflowing, checkOverflow };
}

export interface TruncatedTextProps {
  text: string;
  tooltipContent?: ReactNode;
  alwaysShowTooltip?: boolean;
  className?: string;
  tooltipClassName?: string;
  placement?: TooltipPlacement;
  mono?: boolean;
}

export function TruncatedText({
  text,
  tooltipContent,
  alwaysShowTooltip = false,
  className = "",
  tooltipClassName = "",
  placement = "top",
  mono = false,
}: TruncatedTextProps) {
  const { ref, isOverflowing, checkOverflow } = useIsElementOverflowing(
    `${text}\0${className}`,
    alwaysShowTooltip,
  );

  const shouldShowTooltip = Boolean(text) && (alwaysShowTooltip || isOverflowing);

  const textNode = (
    <span
      ref={ref}
      onMouseEnter={checkOverflow}
      className={`block truncate ${className}`}
    >
      {text}
    </span>
  );

  if (!shouldShowTooltip) {
    return textNode;
  }

  return (
    <Tooltip delay={TOOLTIP_OPEN_DELAY_MS} closeDelay={TOOLTIP_CLOSE_DELAY_MS}>
      <Tooltip.Trigger className="block w-fit max-w-full min-w-0 cursor-default rounded-xs outline-none">
        {textNode}
      </Tooltip.Trigger>
      <Tooltip.Content
        showArrow
        placement={placement}
        className={`${DEFAULT_TOOLTIP_CONTENT_CLASS} ${tooltipClassName}`}
      >
        <Tooltip.Arrow />
        {tooltipContent ?? (
          <span
            className={`block whitespace-pre-wrap wrap-anywhere ${mono ? "os-mono" : ""}`}
          >
            {text}
          </span>
        )}
      </Tooltip.Content>
    </Tooltip>
  );
}

export interface TruncatedCodePillProps {
  text: string;
  maxWidthClass?: string;
  className?: string;
  tooltipContent?: ReactNode;
  alwaysShowTooltip?: boolean;
  placement?: TooltipPlacement;
}

export function TruncatedCodePill({
  text,
  maxWidthClass = "max-w-[200px]",
  className = "",
  tooltipContent,
  alwaysShowTooltip = false,
  placement = "top",
}: TruncatedCodePillProps) {
  const { ref, isOverflowing, checkOverflow } = useIsElementOverflowing(
    `${text}\0${maxWidthClass}`,
    alwaysShowTooltip,
  );

  const shouldShowTooltip = Boolean(text) && (alwaysShowTooltip || isOverflowing);

  const pillNode = (
    <code
      onMouseEnter={checkOverflow}
      className={`os-code-pill max-w-full ${className}`}
    >
      <span ref={ref} className={`block min-w-0 truncate ${maxWidthClass}`}>
        {text}
      </span>
    </code>
  );

  if (!shouldShowTooltip) {
    return pillNode;
  }

  return (
    <Tooltip delay={TOOLTIP_OPEN_DELAY_MS} closeDelay={TOOLTIP_CLOSE_DELAY_MS}>
      <Tooltip.Trigger className="inline-flex max-w-full min-w-0 cursor-default rounded-md outline-none">
        {pillNode}
      </Tooltip.Trigger>
      <Tooltip.Content
        showArrow
        placement={placement}
        className={DEFAULT_TOOLTIP_CONTENT_CLASS}
      >
        <Tooltip.Arrow />
        {tooltipContent ?? (
          <span className="os-mono block whitespace-pre-wrap wrap-anywhere">
            {text}
          </span>
        )}
      </Tooltip.Content>
    </Tooltip>
  );
}

export const TABLE_TOOLTIP_CONFIG = {
  openDelayMs: TOOLTIP_OPEN_DELAY_MS,
  closeDelayMs: TOOLTIP_CLOSE_DELAY_MS,
  contentClassName: DEFAULT_TOOLTIP_CONTENT_CLASS,
} as const;
