import type { NextConfig } from "next";

// Pas de cacheComponents : chaque page relit l'annuaire à la requête, pour
// qu'un changement fait par SCIM se voie au rechargement suivant.
const nextConfig: NextConfig = {
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
