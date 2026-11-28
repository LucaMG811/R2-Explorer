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

export default boot(({ app }) => {
	app.config.globalProperties.$axios = axios;
	app.config.globalProperties.$api = api;
});

export { api };
