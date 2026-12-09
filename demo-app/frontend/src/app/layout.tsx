import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Démo annuaire LDAP",
  description: "Application de test qui consomme la vue LDAP de ldap_scim",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="fr" className="h-full">
      <body className="min-h-full">{children}</body>
    </html>
  );
}
