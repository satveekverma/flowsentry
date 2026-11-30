import type { Metadata } from "next";
import React from "react";

export const metadata: Metadata = {
  title: "FlowSentry — Network Threat Detection SOC",
  description:
    "Hybrid anomaly + supervised flow classification with SHAP explanations",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body
        style={{
          margin: 0,
          fontFamily:
            '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
          backgroundColor: "#0b1020",
          color: "#e6edf3",
        }}
      >
        {children}
      </body>
    </html>
  );
}