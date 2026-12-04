/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: { extend: { colors: { ink: '#080d18', panel: '#101827', line: '#202c3e', accent: '#36d6b5' }, boxShadow: { glow: '0 0 28px rgba(54,214,181,.10)' } } },
  plugins: [],
}
