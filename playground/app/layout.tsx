import type { Metadata, Viewport } from 'next';
import '@fontsource-variable/inter';
import '@fontsource/ibm-plex-mono/400.css';
import './globals.css';

const url = process.env.VERCEL_PROJECT_PRODUCTION_URL ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}` : 'http://localhost:3000';

export const metadata: Metadata = {
  metadataBase: new URL(url),
  title: 'eudi-trust playground: is this certificate trusted in the EU?',
  description:
    'Paste a certificate and check it against the live EU trusted lists with eudi-trust, the open-source TypeScript library for EU Digital Identity Wallet relying parties.',
  openGraph: {
    title: 'Is this certificate trusted in the EU?',
    description: 'Check any certificate against the live EU trusted lists with eudi-trust.',
    images: [{ url: '/og.png', width: 1280, height: 640 }],
  },
  twitter: { card: 'summary_large_image', images: ['/og.png'] },
};

export const viewport: Viewport = { themeColor: '#F3F5F9' };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
