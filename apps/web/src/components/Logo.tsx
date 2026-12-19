import { useId } from "react";

/** The shipbelt mark: a buckle on a diagonal strap, the same drawing as the favicon. */
export function LogoMark({ className = "logo-mark" }: { className?: string }) {
  const clip = useId();
  return (
    <svg className={className} viewBox="0 0 32 32" width="32" height="32" aria-hidden="true" focusable="false">
      <clipPath id={clip}>
        <rect width="32" height="32" rx="8" />
      </clipPath>
      <g clipPath={`url(#${clip})`}>
        <rect width="32" height="32" className="logo-tile" />
        <g transform="rotate(-38 16 16)">
          <rect x="-10" y="12.75" width="52" height="6.5" className="logo-strap" />
          <rect x="8.5" y="9.5" width="15" height="13" rx="3.5" className="logo-buckle" />
          <rect x="11.5" y="14.25" width="9" height="3.5" rx="1.75" className="logo-slot" />
        </g>
      </g>
    </svg>
  );
}
