import type { BackendProvider, ConnectionRow } from "@/lib/workspace";

export type BrandId =
  | "github"
  | "supabase"
  | "firebase"
  | "convex"
  | "pocketbase"
  | "slack"
  | "discord"
  | "email";

export function connectionBrand(c: Pick<ConnectionRow, "type" | "backendProvider">): BrandId {
  if (c.type === "github") return "github";
  return (c.backendProvider ?? "supabase") as BrandId;
}

export function BrandIcon({
  brand,
  size = 18,
}: {
  brand: BrandId | BackendProvider;
  size?: number;
}) {
  switch (brand) {
    case "github":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="currentColor"
          aria-hidden="true"
        >
          <path d="M12 .5C5.65.5.5 5.66.5 12.03c0 5.1 3.3 9.42 7.88 10.95.58.1.79-.25.79-.56 0-.28-.01-1.02-.02-2-3.2.7-3.88-1.54-3.88-1.54-.52-1.34-1.28-1.7-1.28-1.7-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.2 1.77 1.2 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.56-.29-5.25-1.28-5.25-5.72 0-1.26.45-2.3 1.19-3.11-.12-.29-.52-1.47.11-3.06 0 0 .97-.31 3.18 1.19a11.02 11.02 0 0 1 5.8 0c2.2-1.5 3.17-1.19 3.17-1.19.63 1.59.23 2.77.12 3.06.74.81 1.18 1.85 1.18 3.11 0 4.45-2.7 5.42-5.27 5.71.42.36.78 1.06.78 2.15 0 1.55-.01 2.8-.01 3.18 0 .31.21.67.8.56A11.54 11.54 0 0 0 23.5 12.03C23.5 5.66 18.35.5 12 .5Z" />
        </svg>
      );

    case "supabase":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          aria-hidden="true"
        >
          <path
            d="M13.65 21.85c-.58.73-1.75.32-1.76-.61l-.14-9.36h8.26c1.19 0 1.86 1.37 1.12 2.3L13.65 21.85Z"
            fill="#249361"
          />
          <path
            d="M10.35 2.15c.58-.73 1.75-.32 1.76.61l.08 9.36H4.01c-1.19 0-1.86-1.37-1.12-2.3L10.35 2.15Z"
            fill="#3ECF8E"
          />
        </svg>
      );

    case "firebase":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          aria-hidden="true"
        >
          <path
            d="M4.2 18.65 6.82 3.3c.1-.57.86-.7 1.14-.2l2.74 5.05-6.5 10.5Z"
            fill="#FFA000"
          />
          <path
            d="m4.2 18.65 5.62-10.7 2.88 5.42-8.5 5.28Z"
            fill="#F57C00"
          />
          <path
            d="M19.8 18.65 17.5 5.75c-.1-.54-.78-.73-1.13-.3L4.2 18.65l6.58 3.68a2.6 2.6 0 0 0 2.44 0l6.58-3.68Z"
            fill="#FFCA28"
          />
        </svg>
      );

    case "convex":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          aria-hidden="true"
        >
          <path
            d="M12 2.5a9.5 9.5 0 0 0-8.23 14.25l3.9-2.25a5 5 0 0 1 8.66-5l3.9-2.25A9.47 9.47 0 0 0 12 2.5Z"
            fill="#F36436"
          />
          <path
            d="M3.77 16.75A9.5 9.5 0 0 0 19.6 17.7l-3.9-2.25a5 5 0 0 1-8.03-1l-3.9 2.3Z"
            fill="#EE342F"
          />
          <path
            d="M20.23 7.25 16.33 9.5a5 5 0 0 1-.63 5.95l3.9 2.25a9.5 9.5 0 0 0 .63-10.45Z"
            fill="#F9A825"
          />
        </svg>
      );

    case "pocketbase":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          aria-hidden="true"
        >
          <rect
            x="3"
            y="3"
            width="18"
            height="18"
            rx="5"
            fill="currentColor"
            fillOpacity="0.14"
            stroke="currentColor"
            strokeWidth="1.6"
          />
          <path
            d="M8 8.5h4.4a2.8 2.8 0 0 1 0 5.6H10.2V17H8V8.5Zm2.2 2v1.6h2a.8.8 0 0 0 0-1.6h-2Z"
            fill="currentColor"
          />
          <circle cx="16.2" cy="15.5" r="1.6" fill="#10B981" />
        </svg>
      );

    case "slack":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          aria-hidden="true"
        >
          <path
            d="M6.2 14.6a2.1 2.1 0 1 1-2.1-2.1h2.1v2.1Zm1.05 0a2.1 2.1 0 1 1 4.2 0v5.25a2.1 2.1 0 1 1-4.2 0V14.6Z"
            fill="#E01E5A"
          />
          <path
            d="M9.35 6.2a2.1 2.1 0 1 1 2.1-2.1v2.1h-2.1Zm0 1.05a2.1 2.1 0 1 1 0 4.2H4.1a2.1 2.1 0 1 1 0-4.2h5.25Z"
            fill="#36C5F0"
          />
          <path
            d="M17.8 9.35a2.1 2.1 0 1 1 2.1 2.1h-2.1v-2.1Zm-1.05 0a2.1 2.1 0 1 1-4.2 0V4.1a2.1 2.1 0 1 1 4.2 0v5.25Z"
            fill="#2EB67D"
          />
          <path
            d="M14.65 17.8a2.1 2.1 0 1 1-2.1 2.1v-2.1h2.1Zm0-1.05a2.1 2.1 0 1 1 0-4.2h5.25a2.1 2.1 0 1 1 0 4.2h-5.25Z"
            fill="#ECB22E"
          />
        </svg>
      );

    case "discord":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="#5865F2"
          aria-hidden="true"
        >
          <path d="M19.73 4.87A18.2 18.2 0 0 0 15.2 3.47c-.2.36-.43.84-.59 1.22a16.85 16.85 0 0 0-5.22 0c-.16-.38-.4-.86-.6-1.22a18.14 18.14 0 0 0-4.53 1.4C1.4 9.17.62 13.36 1 17.5a18.4 18.4 0 0 0 5.56 2.82c.45-.61.85-1.26 1.19-1.95-.65-.25-1.28-.56-1.87-.92.16-.12.31-.24.46-.37 3.6 1.68 7.52 1.68 11.08 0 .15.13.3.25.46.37-.59.36-1.22.67-1.87.92.34.69.74 1.34 1.19 1.95a18.33 18.33 0 0 0 5.57-2.82c.45-4.8-.77-8.95-3.04-12.63ZM8.35 14.95c-1.08 0-1.97-.99-1.97-2.2s.87-2.21 1.97-2.21c1.1 0 1.99 1 1.97 2.2 0 1.22-.87 2.21-1.97 2.21Zm7.3 0c-1.08 0-1.97-.99-1.97-2.2s.87-2.21 1.97-2.21c1.1 0 1.99 1 1.97 2.2 0 1.22-.86 2.21-1.97 2.21Z" />
        </svg>
      );

    case "email":
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="none"
          stroke="#60A5FA"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <rect x="2.5" y="4.5" width="19" height="15" rx="3" />
          <path d="m3.5 6.5 8.5 6 8.5-6" />
        </svg>
      );
  }
}

export function BrandTile({
  brand,
  size = "md",
}: {
  brand: BrandId | BackendProvider;
  size?: "sm" | "md" | "lg";
}) {
  const iconPx = size === "sm" ? 15 : size === "lg" ? 22 : 19;
  return (
    <span className={`brand-tile brand-tile-${size} brand-${brand}`} aria-hidden="true">
      <BrandIcon brand={brand} size={iconPx} />
    </span>
  );
}
