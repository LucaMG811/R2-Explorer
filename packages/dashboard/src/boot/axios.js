import axios from "axios";
import { boot } from "quasar/wrappers";

let url = window.location.origin;
if (process.env.NODE_ENV === "development") {
	url = process.env.VUE_APP_SERVER_URL || "http://localhost:8787";
}

const api = axios.create({
	baseURL: `${url}/api`,
	withCredentials: true,
});

export default boot(({ app, router }) => {
	app.config.globalProperties.$axios = axios;
	app.config.globalProperties.$api = api;

	api.interceptors.response.use(
		(response) => response,
		async (error) => {
			const status = error?.response?.status;
			const reqUrl = error?.config?.url || "";
			const isAuthEndpoint =
				reqUrl.includes("/auth/login") ||
				reqUrl.includes("/auth/setup") ||
				reqUrl.includes("/auth/me");

			if (status === 401 && !isAuthEndpoint && router) {
				const currentRoute = router.currentRoute.value;
				if (currentRoute?.name !== "login") {
					await router.replace({
						name: "login",
						query: { redirect: currentRoute?.fullPath || "/" },
					});
				}
			}

			return Promise.reject(error);
		},
	);
});

export { api };
