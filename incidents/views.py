
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.conf import settings
from django.urls import reverse, reverse_lazy
from django.views.generic import CreateView, DeleteView, DetailView, ListView, TemplateView

from .forms import IncidentForm
from .models import Incident


class OwnedIncidentsMixin(LoginRequiredMixin):
    def get_queryset(self):
        queryset = Incident.objects.select_related("created_by")

        if self.request.user.is_staff:
            return queryset

        return queryset.filter(created_by=self.request.user)


class IncidentListView(OwnedIncidentsMixin, ListView):
    model = Incident
    template_name = "incidents/list.html"
    context_object_name = "incidents"
    paginate_by = 10


class IncidentDetailView(OwnedIncidentsMixin, DetailView):
    model = Incident
    template_name = "incidents/detail.html"
    context_object_name = "incident"


class IncidentCreateView(LoginRequiredMixin, CreateView):
    model = Incident
    form_class = IncidentForm
    template_name = "incidents/form.html"

    def form_valid(self, form):
        form.instance.created_by = self.request.user
        response = super().form_valid(form)
        messages.success(self.request, "Your incident has been recorded.")
        return response

    def get_success_url(self):
        return reverse("incidents:detail", kwargs={"pk": self.object.pk})


class StaffRequiredMixin(LoginRequiredMixin, UserPassesTestMixin):
    def test_func(self):
        return self.request.user.is_staff


class PortfolioAccessMixin(LoginRequiredMixin, UserPassesTestMixin):
    """Restrict the CV on the server, including direct URL requests."""

    def test_func(self):
        user = self.request.user
        return user.is_staff or (
            bool(settings.PORTFOLIO_OWNER_USERNAME)
            and (
                user.get_username().casefold()
                == settings.PORTFOLIO_OWNER_USERNAME.casefold()
                or user.email.casefold()
                == settings.PORTFOLIO_OWNER_USERNAME.casefold()
            )
        )


class PortfolioView(PortfolioAccessMixin, TemplateView):
    template_name = "portfolio/home.html"


class IncidentDeleteView(StaffRequiredMixin, DeleteView):
    model = Incident
    template_name = "incidents/confirm_delete.html"
    success_url = reverse_lazy("incidents:list")

    def form_valid(self, form):
        messages.success(self.request, "Incident deleted successfully.")
        return super().form_valid(form)
