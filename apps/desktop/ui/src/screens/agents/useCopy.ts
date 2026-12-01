import { useToast } from "../../ui";

/** Copies plain text and tells the person with a toast. For text that holds no secret. */
export function useCopy(done: string, failed: string): (text: string) => Promise<void> {
  const toast = useToast();
  return async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      toast.push({ tone: "success", title: done });
    } catch {
      toast.push({ tone: "error", title: failed });
    }
  };
}
