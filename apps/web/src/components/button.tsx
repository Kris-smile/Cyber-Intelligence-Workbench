import { clsx } from "clsx";
import type { ComponentProps } from "react";
import { twMerge } from "tailwind-merge";

export function Button({ className, ...props }: ComponentProps<"button">) {
  return <button className={twMerge(clsx(
    "inline-flex min-h-11 items-center justify-center rounded-md bg-teal-300 px-4",
    "font-semibold text-slate-950 hover:bg-teal-200 focus-visible:outline-2",
    "focus-visible:outline-offset-4 focus-visible:outline-teal-300 disabled:opacity-50",
    className,
  ))} {...props} />;
}
