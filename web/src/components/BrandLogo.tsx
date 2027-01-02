"use client";

export default function BrandLogo({
  label = "graystrike",
  size = 24,
  darkSurface = true,
}: {
  label?: string;
  size?: number;
  darkSurface?: boolean;
}) {
  const badgeSize = size + 8;
  return (
    <>
      {darkSurface ? (
        <span
          style={{
            width: `${badgeSize}px`,
            height: `${badgeSize}px`,
            borderRadius: "9px",
            background: "#ffffff",
            display: "inline-flex",
            alignItems: "center",
            justifyContent: "center",
            padding: "3px",
            boxShadow: "0 1px 3px rgba(0, 0, 0, 0.22)",
            flexShrink: 0,
          }}
        >
          <img
            src="/images/graystrike-logo-mark.png"
            alt=""
            width={size}
            height={size}
            style={{ width: `${size}px`, height: `${size}px`, objectFit: "contain", display: "block" }}
          />
        </span>
      ) : (
        <img
          src="/images/graystrike-logo-mark.png"
          alt=""
          width={size + 4}
          height={size + 4}
          style={{ width: `${size + 4}px`, height: `${size + 4}px`, objectFit: "contain", display: "block", flexShrink: 0 }}
        />
      )}
      <span>{label}</span>
    </>
  );
}
