import type { MetadataRoute } from 'next';

const base = process.env.VERCEL_PROJECT_PRODUCTION_URL ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}` : 'http://localhost:3000';

export default function robots(): MetadataRoute.Robots {
  // The page is for everyone; the API is for the page, so crawlers stay off it.
  return { rules: { userAgent: '*', allow: '/', disallow: '/api/' }, sitemap: `${base}/sitemap.xml` };
}
