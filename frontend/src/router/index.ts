import { createRouter, createWebHistory } from "vue-router";

import { extractOAuthQuery } from "@/api/client";
import { useAuthStore } from "@/stores/auth";
import AccountView from "@/views/AccountView.vue";
import AdminClientsView from "@/views/AdminClientsView.vue";
import ConsentView from "@/views/ConsentView.vue";
import LoginView from "@/views/LoginView.vue";
import RegisterView from "@/views/RegisterView.vue";

const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: "/",
      redirect: "/account",
    },
    {
      path: "/login",
      name: "login",
      component: LoginView,
    },
    {
      path: "/register",
      name: "register",
      component: RegisterView,
    },
    {
      path: "/consent",
      name: "consent",
      component: ConsentView,
      meta: { requiresAuth: true },
    },
    {
      path: "/account",
      name: "account",
      component: AccountView,
      meta: { requiresAuth: true },
    },
    {
      path: "/admin/clients",
      name: "admin-clients",
      component: AdminClientsView,
      meta: { requiresAuth: true, requiresAdmin: true },
    },
    {
      path: "/:pathMatch(.*)*",
      redirect: "/",
    },
  ],
});

router.beforeEach(async (to) => {
  const auth = useAuthStore();
  if (!auth.loaded) {
    await auth.fetchMe();
  }

  if (
    (to.name === "login" || to.name === "register") &&
    auth.user &&
    !extractOAuthQuery(to.query)
  ) {
    return { name: "account" };
  }
  if (to.meta.requiresAuth && !auth.user) {
    return {
      name: "login",
      query: to.name === "consent" ? to.query : undefined,
    };
  }
  if (to.meta.requiresAdmin && !auth.user?.is_admin) {
    return { name: "account" };
  }
  return true;
});

export default router;
