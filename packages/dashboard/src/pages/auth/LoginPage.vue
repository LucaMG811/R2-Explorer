<template>
  <q-page class="flex flex-center">
    <q-card class="q-pa-md shadow-2" bordered style="min-width: 340px; max-width: 420px; width: 100%;">
      <q-card-section class="text-center">
        <div class="text-grey-9 text-h5 text-weight-bold">Sign in</div>
        <div class="text-grey-8">Enter your username and password to access the panel.</div>
      </q-card-section>

      <q-card-section v-if="showError">
        <q-banner inline-actions class="text-white bg-red rounded-borders">
          {{ showError }}
        </q-banner>
      </q-card-section>

      <q-card-section>
        <q-form @submit="onSubmit" class="q-gutter-sm">
          <q-input
            filled
            v-model="form.username"
            label="Username"
            lazy-rules
            :rules="[(val) => (val && val.length > 0) || 'Username is required']"
            type="text"
          />

          <q-input
            filled
            v-model="form.password"
            label="Password"
            lazy-rules
            :rules="[(val) => (val && val.length > 0) || 'Password is required']"
            type="password"
          />

          <q-toggle v-model="form.remind" label="Remember me" />

          <div class="q-mt-md">
            <q-btn :loading="loading" label="Sign in" type="submit" color="primary" class="full-width" />
          </div>
        </q-form>
      </q-card-section>
    </q-card>
  </q-page>
</template>

<script>
import { useAuthStore } from "stores/auth-store";
import { useMainStore } from "stores/main-store";
import { defineComponent } from "vue";

export default defineComponent({
	name: "login-page",
	data() {
		return {
			loading: false,
			showError: "",
			form: {
				username: "",
				password: "",
				remind: true,
			},
		};
	},
	methods: {
		async onSubmit() {
			const authStore = useAuthStore();
			const mainStore = useMainStore();
			this.loading = true;
			this.showError = "";

			try {
				await authStore.LogIn(this.$router, this.form);

				const redirectParam = this.$route.query.redirect;
				if (
					redirectParam &&
					typeof redirectParam === "string" &&
					!redirectParam.startsWith("/auth/login")
				) {
					await this.$router.replace(redirectParam);
					return;
				}

				if (Array.isArray(mainStore.buckets) && mainStore.buckets.length > 0) {
					await this.$router.replace({
						name: "files-home",
						params: { bucket: mainStore.buckets[0].name },
					});
				} else {
					await this.$router.replace({ name: "home" });
				}
			} catch (error) {
				const msg =
					error?.response?.data?.error ||
					error?.message ||
					"Invalid username or password";
				this.showError = typeof msg === "string" ? msg : "Authentication error";
			} finally {
				this.loading = false;
			}
		},
	},
});
</script>
