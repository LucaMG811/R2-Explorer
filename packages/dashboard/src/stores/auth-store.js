import { api } from "boot/axios";
import { defineStore } from "pinia";
import { useMainStore } from "stores/main-store";

export const useAuthStore = defineStore("auth", {
	state: () => ({
		user: null,
		needsAuth: false,
		authError: "",
	}),
	getters: {
		isAuthenticated: (state) => !!state.user,
		StateUser: (state) => state.user,
	},
	actions: {
		async LogIn(router, form) {
			const mainStore = useMainStore();
			this.authError = "";

			try {
				const { data } = await api.post("/auth/login", {
					username: form.username,
					password: form.password,
				});

				this.user = data?.user || { username: form.username };
				this.needsAuth = false;

				await mainStore.loadServerConfigs(router, this.q);
			} catch (e) {
				const msg =
					e?.response?.data?.error ||
					e?.message ||
					"Usuario o contraseña inválidos";
				this.authError = typeof msg === "string" ? msg : "Error al iniciar sesión";
				this.user = null;
				this.needsAuth = true;
				throw new Error(this.authError);
			}
		},
		async CheckLoginInStorage(router, q) {
			const mainStore = useMainStore();
			try {
				const { data } = await api.get("/auth/me");
				this.user = data?.user || data || { authenticated: true };
				this.needsAuth = false;
				await mainStore.loadServerConfigs(router, q, true);
				return true;
			} catch (e) {
				this.user = null;
				if (e?.response?.status === 401) {
					this.needsAuth = true;
				}
				return false;
			}
		},
		async LogOut(router) {
			try {
				await api.post("/auth/logout");
			} catch (_) {
				// Ignorar si ya expiró la sesión
			}
			this.user = null;
			this.needsAuth = true;
			if (router) {
				await router.replace({ name: "login" });
			}
		},
	},
});
