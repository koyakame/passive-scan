/**
 * Tailwind v3 configuration — pure JS (PostCSS), no native binaries.
 *
 * Every colour and the font stack resolve to the CSS variables declared in
 * `src/styles/global.css`, which keeps the dark-scheme override there working for
 * every utility. Class names are unchanged from the previous v4 setup
 * (`bg-canvas`, `text-ink`, `border-line`, `bg-brand-soft`, …).
 *
 * @type {import('tailwindcss').Config}
 */
export default {
  content: ['./src/**/*.{astro,html,js,jsx,ts,tsx,md,mdx}'],
  theme: {
    extend: {
      colors: {
        canvas: 'var(--color-canvas)',
        surface: 'var(--color-surface)',
        ink: 'var(--color-ink)',
        muted: 'var(--color-muted)',
        line: 'var(--color-line)',
        brand: {
          DEFAULT: 'var(--color-brand)',
          soft: 'var(--color-brand-soft)',
        },
      },
      fontFamily: {
        sans: 'var(--font-sans)',
      },
    },
  },
  plugins: [],
};
