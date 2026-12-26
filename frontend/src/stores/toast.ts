import { defineStore } from "pinia";
import { ref } from "vue";

export type ToastVariant = "default" | "success" | "danger";

export interface ToastItem {
  id: number;
  title: string;
  description?: string;
  variant: ToastVariant;
  open: boolean;
}

export const useToastStore = defineStore("toast", () => {
  const items = ref<ToastItem[]>([]);
  let counter = 1;

  function show(title: string, options: { description?: string; variant?: ToastVariant } = {}) {
    const id = counter++;
    items.value.push({
      id,
      title,
      description: options.description,
      variant: options.variant ?? "default",
      open: true,
    });
  }

  function dismiss(id: number) {
    items.value = items.value.filter((item) => item.id !== id);
  }

  return { items, show, dismiss };
});
