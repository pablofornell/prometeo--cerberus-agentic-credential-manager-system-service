import { useId, type ReactNode } from "react";
import { cx } from "../../ui";

export interface ChoiceOption<V extends string> {
  value: V;
  title: string;
  /** One line under the title. */
  desc: string;
  /** The choice that blocks something is drawn in the danger colour. */
  danger?: boolean;
  /** Shown inside the card while it is chosen. It sits outside the radio's label, so it may hold controls. */
  extra?: ReactNode;
}

interface Props<V extends string> {
  /** The id of the heading that names the group. */
  labelledBy: string;
  value: V;
  options: readonly ChoiceOption<V>[];
  onChange: (value: V) => void;
  disabled?: boolean;
  /** `grid` lays cards side by side, `list` stacks them. */
  layout?: "grid" | "list";
}

/**
 * Cards for a single choice. Each card is a real radio, so the arrow keys, the group and the checked state come from the
 * browser and the screen reader. The whole card is the click target.
 */
export function ChoiceCards<V extends string>({ labelledBy, value, options, onChange, disabled = false, layout = "grid" }: Props<V>) {
  const name = useId();
  return (
    <div role="radiogroup" aria-labelledby={labelledBy} className={cx("opts", layout)}>
      {options.map((o) => {
        const id = `${name}-${o.value}`;
        const checked = o.value === value;
        return (
          <div key={o.value} className={cx("opt", checked && "on", o.danger && "danger", disabled && "off")}>
            <label className="opt-main">
              <input
                type="radio"
                name={name}
                value={o.value}
                checked={checked}
                disabled={disabled}
                aria-labelledby={`${id}-t`}
                aria-describedby={`${id}-d`}
                onChange={() => onChange(o.value)}
              />
              <span className="opt-text">
                <span id={`${id}-t`} className="opt-title">{o.title}</span>
                <span id={`${id}-d`} className="opt-desc">{o.desc}</span>
              </span>
            </label>
            {checked && o.extra}
          </div>
        );
      })}
    </div>
  );
}
