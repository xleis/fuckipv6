import {
  Children,
  Fragment,
  isValidElement,
  useCallback,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown } from "lucide-react";

export type SelectChangeEvent = {
  target: { value: string };
  currentTarget: { value: string };
  preventDefault: () => void;
  stopPropagation: () => void;
};

type SelectOption = {
  value: string;
  label: string;
  disabled: boolean;
};

function textOf(children: ReactNode): string {
  let text = "";
  Children.forEach(children, (child) => {
    if (typeof child === "string" || typeof child === "number") {
      text += String(child);
    } else if (Array.isArray(child)) {
      text += textOf(child);
    } else if (isValidElement(child)) {
      const props = child.props as { children?: ReactNode };
      text += textOf(props.children);
    }
  });
  return text;
}

function collectOptions(children: ReactNode): SelectOption[] {
  const options: SelectOption[] = [];
  Children.forEach(children, (child) => {
    if (!isValidElement(child)) return;
    const props = child.props as {
      value?: unknown;
      disabled?: boolean;
      children?: ReactNode;
    };
    if (child.type === "option") {
      options.push({
        value: props.value !== undefined ? String(props.value) : textOf(props.children),
        label: textOf(props.children),
        disabled: props.disabled === true,
      });
    } else if (child.type === Fragment || Array.isArray(props.children)) {
      options.push(...collectOptions(props.children));
    }
  });
  return options;
}

type SelectProps = Omit<
  ButtonHTMLAttributes<HTMLButtonElement>,
  "onChange" | "value" | "children" | "type" | "disabled"
> & {
  value?: string;
  onChange?: (event: SelectChangeEvent) => void;
  disabled?: boolean;
  children?: ReactNode;
  className?: string;
  menuClassName?: string;
  menuMinWidth?: number;
};

export function Select({
  value = "",
  onChange,
  disabled = false,
  children,
  className,
  menuClassName,
  menuMinWidth = 120,
  onClick,
  ...buttonProps
}: SelectProps) {
  const options = collectOptions(children);
  const selectedIndex = options.findIndex((option) => option.value === value);
  const selected = selectedIndex >= 0 ? options[selectedIndex] : undefined;
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(selectedIndex >= 0 ? selectedIndex : 0);
  const [position, setPosition] = useState({
    left: 0,
    top: 0,
    width: 0,
    openAbove: false,
  });
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuId = useId();
  const isOpen = open && !disabled;

  const updatePosition = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const menuHeight = menuRef.current?.offsetHeight ?? Math.min(options.length * 36 + 10, 300);
    const openAbove = window.innerHeight - rect.bottom < menuHeight + 8 && rect.top > menuHeight + 8;
    const width = Math.max(rect.width, menuMinWidth);
    let left = rect.left;
    if (left + width > window.innerWidth - 8) {
      left = Math.max(8, window.innerWidth - width - 8);
    }
    setPosition({
      left,
      top: openAbove ? rect.top - 4 : rect.bottom + 4,
      width,
      openAbove,
    });
  }, [menuMinWidth, options.length]);

  const openMenu = useCallback((startIndex?: number) => {
    if (disabled) return;
    setActive(
      startIndex ?? (selectedIndex >= 0 ? selectedIndex : 0),
    );
    updatePosition();
    setOpen(true);
  }, [disabled, selectedIndex, updatePosition]);

  const close = useCallback(() => {
    setOpen(false);
    triggerRef.current?.focus();
  }, []);

  function emitChange(next: string) {
    onChange?.({
      target: { value: next },
      currentTarget: { value: next },
      preventDefault() {},
      stopPropagation() {},
    });
  }

  function commit(option: SelectOption | undefined) {
    if (!option || option.disabled) return;
    if (option.value !== value) emitChange(option.value);
    setOpen(false);
    triggerRef.current?.focus();
  }

  function move(delta: number) {
    if (!options.length) return;
    let index = active;
    for (let step = 0; step < options.length; step += 1) {
      index = (index + delta + options.length) % options.length;
      if (!options[index]?.disabled) {
        setActive(index);
        return;
      }
    }
  }

  function handleKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    if (disabled) return;
    if (!isOpen) {
      if (event.key === "ArrowDown" || event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openMenu(selectedIndex >= 0 ? selectedIndex : 0);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        openMenu(options.length - 1);
      }
      return;
    }
    switch (event.key) {
      case "ArrowDown":
        event.preventDefault();
        move(1);
        break;
      case "ArrowUp":
        event.preventDefault();
        move(-1);
        break;
      case "Home":
        event.preventDefault();
        setActive(0);
        break;
      case "End":
        event.preventDefault();
        setActive(options.length - 1);
        break;
      case "Enter":
      case " ":
        event.preventDefault();
        commit(options[active]);
        break;
      case "Escape":
        event.preventDefault();
        event.stopPropagation();
        close();
        break;
      case "Tab":
        setOpen(false);
        break;
      default:
        break;
    }
  }

  useLayoutEffect(() => {
    if (!isOpen) return;
    updatePosition();
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node;
      if (triggerRef.current?.contains(target) || menuRef.current?.contains(target)) return;
      setOpen(false);
    };
    const onViewportChange = () => updatePosition();
    document.addEventListener("pointerdown", onPointerDown, true);
    window.addEventListener("resize", onViewportChange);
    window.addEventListener("scroll", onViewportChange, true);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown, true);
      window.removeEventListener("resize", onViewportChange);
      window.removeEventListener("scroll", onViewportChange, true);
    };
  }, [isOpen, updatePosition]);

  const labelText = selected?.label ?? (value || "—");

  return (
    <span
      className={className ? `ui-select ${className}` : "ui-select"}
      data-disabled={disabled ? "true" : undefined}
      data-open={isOpen ? "true" : undefined}
    >
      <button
        {...buttonProps}
        ref={triggerRef}
        type="button"
        role="combobox"
        className="ui-select-trigger"
        aria-haspopup="listbox"
        aria-expanded={isOpen}
        aria-controls={isOpen ? menuId : undefined}
        aria-activedescendant={isOpen && options[active] ? `${menuId}-option-${active}` : undefined}
        disabled={disabled}
        data-open={isOpen ? "true" : undefined}
        onClick={(event: MouseEvent<HTMLButtonElement>) => {
          onClick?.(event);
          if (disabled) return;
          if (isOpen) setOpen(false);
          else openMenu(selectedIndex >= 0 ? selectedIndex : 0);
        }}
        onKeyDown={handleKeyDown}
      >
        <span className="ui-select-value">{labelText}</span>
        <ChevronDown className="ui-select-chevron" size={15} aria-hidden="true" />
      </button>
      {isOpen
        ? createPortal(
            <div
              ref={menuRef}
              id={menuId}
              role="listbox"
              className={
                menuClassName
                  ? `ui-select-menu ${menuClassName}`
                  : "ui-select-menu"
              }
              aria-label={buttonProps["aria-label"]}
              style={{
                left: position.left,
                top: position.top,
                width: position.width,
                minWidth: position.width,
                transform: position.openAbove ? "translateY(-100%)" : undefined,
              }}
            >
              {options.map((option, index) => (
                <button
                  key={`${option.value}-${index}`}
                  id={`${menuId}-option-${index}`}
                  type="button"
                  role="option"
                  aria-selected={option.value === value}
                  disabled={option.disabled}
                  tabIndex={-1}
                  className="ui-select-option"
                  data-active={index === active ? "true" : undefined}
                  onPointerEnter={() => {
                    if (!option.disabled) setActive(index);
                  }}
                  onClick={() => commit(option)}
                >
                  <Check
                    size={14}
                    aria-hidden="true"
                    className="ui-select-check"
                    data-visible={option.value === value ? "true" : undefined}
                  />
                  <span>{option.label}</span>
                </button>
              ))}
            </div>,
            document.body,
          )
        : null}
    </span>
  );
}
