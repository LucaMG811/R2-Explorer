import { api } from "boot/axios";
import { defineStore } from "pinia";

function extractErrorMessage(error) {
	const data = error?.response?.data;
	if (typeof data === "string" && data.trim()) {
		return data;
	}
	if (data && typeof data === "object") {
		if (typeof data.error === "string" && data.error.trim()) {
			return data.error;
		}
		if (typeof data.message === "string" && data.message.trim()) {
			return data.message;
		}
	}
	if (typeof error?.message === "string" && error.message.trim()) {
		return error.message;
	}
	return "Error de conexión con el servidor";
}

export const useMainStore = defineStore("main", {
	state: () => ({
		// Config
		apiReadonly: true,
		auth: {},
		config: {},
		version: "",
		showHiddenFiles: false,

		// Frontend data
		buckets: [],
	}),
	getters: {
		serverUrl() {
			if (process.env.NODE_ENV === "development") {
				return process.env.VUE_APP_SERVER_URL || "http://localhost:8787";
			}
			return window.location.origin;
		},
	},
	actions: {
		async loadServerConfigs(router, q, handleError = false) {
			try {
				const response = await api.get("/server/config", {
					validateStatus: (status) => status >= 200 && status < 300,
				});

				this.apiReadonly = response.data.config?.readonly ?? true;
				this.config = response.data.config || {};
				this.auth = response.data.auth || {};
				this.version = response.data.version || "";
				this.showHiddenFiles = response.data.config?.showHiddenFiles ?? false;
				this.buckets = Array.isArray(response.data.buckets)
					? response.data.buckets
					: [];

				const url = new URL(window.location.href);
				const nextParam = url.searchParams.get("next");
				if (nextParam && router) {
					await router.replace(nextParam);
				} else if (
					router &&
					(url.pathname === "/" || url.pathname === "/auth/login") &&
					this.buckets.length > 0
				) {
					await router.push({
						name: "files-home",
						params: { bucket: this.buckets[0].name },
					});
				}

				return true;
			} catch (error) {
				console.log(error);
				const status = error?.response?.status;

				if (status === 302) {
					const nextUrl = error.response.headers?.location || error.response.headers?.Location;
					if (nextUrl) {
						window.location.replace(nextUrl);
					}
					return false;
				}

				if (status === 401 && router) {
					const currentRoute = router.currentRoute.value;
					if (currentRoute?.name !== "login") {
						await router.replace({
							name: "login",
							query: { redirect: currentRoute?.fullPath || "/" },
						});
					}
					return false;
				}

				if (handleError) {
					const msg = extractErrorMessage(error);
					if (q?.notify) {
						q.notify({
							type: "negative",
							message: msg,
							timeout: 10000,
						});
					}
				} else {
					throw new Error(extractErrorMessage(error));
				}
			}

			return false;
		},
	},
});
