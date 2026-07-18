import type { Metadata } from "next";
import { Poppins } from "next/font/google";
import "./globals.css";
import ConsoleWelcome from "./components/ConsoleWelcome";
import VisitorTracker from "./components/VisitorTracker";

const poppins = Poppins({
  weight: ["100", "200", "300", "400", "500", "600", "700", "800", "900"],
  subsets: ["latin"],
  variable: "--font-poppins",
});

export const metadata: Metadata = {
  title: "" – WebApp",
  description:
    "" – WebApp, a feature e-commerce for modern web security training.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className={`${poppins.variable} font-poppins antialiased`}>
        {children}
        <ConsoleWelcome />
        <VisitorTracker />
      </body>
    </html>
  );
}
