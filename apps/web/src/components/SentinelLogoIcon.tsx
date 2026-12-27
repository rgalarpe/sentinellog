interface SentinelLogoIconProps {
  className?: string;
}

/**
 * Vectorized SentinelLog shield & verification badge icon.
 * Matches `apps/web/public/favicon.svg` identically for crisp header,
 * browser tab, and About modal branding.
 */
export function SentinelLogoIcon({
  className = "w-10 h-10 shrink-0",
}: SentinelLogoIconProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 128 128"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      {/* Outer mint-emerald shield fill */}
      <path
        d="M60.5 14C48.5 23.2 33.8 27.6 19.8 28.4C18.3 28.5 17.2 29.7 17.2 31.2C17.2 66.2 28.8 97.6 58.6 112.8C59.8 113.4 61.2 113.4 62.4 112.8C92.2 97.6 103.8 66.2 103.8 31.2C103.8 29.7 102.7 28.5 101.2 28.4C87.2 27.6 72.5 23.2 60.5 14Z"
        fill="#74C98E"
      />
      {/* Outer shield outline */}
      <path
        d="M103.5 39.2C101.6 71.2 89.2 99.2 62.4 112.8C61.2 113.4 59.8 113.4 58.6 112.8C28.8 97.6 17.2 66.2 17.2 31.2C17.2 29.7 18.3 28.5 19.8 28.4C33.8 27.6 48.5 23.2 60.5 14C72.5 23.2 87.2 27.6 101.2 28.4C102.7 28.5 103.8 29.7 103.8 31.2V33.1"
        stroke="#3F4952"
        strokeWidth="4.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />

      {/* Inner ice-gray inset shield fill */}
      <path
        d="M60.5 25.2C50.4 32.5 38.2 36.2 27.5 37C27.5 64.8 37.3 89.8 60.5 102C83.7 89.8 93.5 64.8 93.5 37C82.8 36.2 70.6 32.5 60.5 25.2Z"
        fill="#E5EBF0"
      />
      {/* Inner shield outline */}
      <path
        d="M44.5 33.4C50.2 31.3 55.6 28.6 60.5 25.2C70.6 32.5 82.8 36.2 93.5 37C93.5 64.8 83.7 89.8 60.5 102C37.3 89.8 27.5 64.8 27.5 37C30.8 36.8 34.2 36.2 37.6 35.4"
        stroke="#3F4952"
        strokeWidth="4.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />

      {/* Centered slate-blue keyhole */}
      <path
        d="M60.5 46.8C55.4 46.8 51.3 50.9 51.3 56C51.3 59 52.8 61.7 55 63.4L52.8 72.1C52.5 73.3 53.4 74.5 54.6 74.5H66.4C67.6 74.5 68.5 73.3 68.2 72.1L66 63.4C68.2 61.7 69.7 59 69.7 56C69.7 50.9 65.6 46.8 60.5 46.8Z"
        fill="#7E91A0"
        stroke="#3F4952"
        strokeWidth="4.1"
        strokeLinecap="round"
        strokeLinejoin="round"
      />

      {/* Bottom-right golden checkmark badge */}
      <circle cx="87.5" cy="89" r="23.5" fill="#FDE168" />
      <path
        d="M108.4 78.4C110.1 81.6 111 85.2 111 89C111 102 100.5 112.5 87.5 112.5C74.5 112.5 64 102 64 89C64 76 74.5 65.5 87.5 65.5C94.3 65.5 100.4 68.4 104.7 73"
        stroke="#3F4952"
        strokeWidth="4.6"
        strokeLinecap="round"
      />
      <path
        d="M78 89.2L84.8 96L98.4 82.4"
        stroke="#3F4952"
        strokeWidth="5.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
