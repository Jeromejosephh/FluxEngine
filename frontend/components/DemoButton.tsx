"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { loginWhenAwake, wakeServer } from "@/src/api";

const EMAIL = process.env.NEXT_PUBLIC_DEMO_EMAIL;
const PASSWORD = process.env.NEXT_PUBLIC_DEMO_PASSWORD;
const SLOW_AFTER_MS = 3000;

const base =
  "inline-flex min-h-12 items-center justify-center rounded px-6 font-medium transition-colors disabled:opacity-70";
const colours = {
  blue: { button: "bg-[#007acc] text-white hover:bg-[#0069ac]", message: "text-[#a6a6a6]" },
  white: { button: "bg-white text-[#005a96] hover:bg-[#e6f2fa]", message: "text-white" },
};

export function DemoButton({ colour = "blue" }: { colour?: keyof typeof colours }) {
  const className = `${base} ${colours[colour].button}`;
  const router = useRouter();
  const [opening, setOpening] = useState(false);
  const [message, setMessage] = useState("");

  useEffect(wakeServer, []);

  if (!EMAIL || !PASSWORD) {
    return (
      <Link href="/login" className={className}>
        Sign in
      </Link>
    );
  }

  async function openDemo(email: string, password: string) {
    setOpening(true);
    setMessage("");
    const slow = setTimeout(
      () => setMessage("Waking up the server… This can take up to a minute."),
      SLOW_AFTER_MS
    );
    try {
      const { access_token } = await loginWhenAwake(email, password);
      localStorage.setItem("token", access_token);
      router.push("/dashboard");
    } catch {
      setMessage("The demo couldn't open. Please try again in a minute.");
      setOpening(false);
    } finally {
      clearTimeout(slow);
    }
  }

  return (
    <>
      <button
        type="button"
        disabled={opening}
        onClick={() => openDemo(EMAIL, PASSWORD)}
        className={className}
      >
        {opening ? "Opening the demo…" : "Try the demo"}
      </button>
      <p role="status" className={`order-last min-h-5 basis-full text-sm ${colours[colour].message}`}>
        {message}
      </p>
    </>
  );
}
