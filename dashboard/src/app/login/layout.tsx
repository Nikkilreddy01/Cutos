export const metadata = {
  title: "Sign In — CLIF NEXUS",
  description: "Sign in to CLIF NEXUS Security Operations Center",
};

export default function LoginLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  // Render children directly — the login page provides its own html/body
  return children;
}
