from django import forms
from django.utils.html import strip_tags


class RideRequestForm(forms.Form):
    pickup_location = forms.CharField(max_length=255)
    dropoff_location = forms.CharField(max_length=255)

    def clean_pickup_location(self):
        value = self.cleaned_data['pickup_location'].strip()
        value = strip_tags(value)
        if len(value) < 3:
            raise forms.ValidationError('Pickup location is too short.')
        return value

    def clean_dropoff_location(self):
        value = self.cleaned_data['dropoff_location'].strip()
        value = strip_tags(value)
        if len(value) < 3:
            raise forms.ValidationError('Dropoff location is too short.')
        return value


class RideReviewForm(forms.Form):
    rating = forms.IntegerField(min_value=1, max_value=5)
    review_text = forms.CharField(required=False, max_length=500)

    def clean_review_text(self):
        value = self.cleaned_data.get('review_text', '').strip()
        return strip_tags(value)


class RideHistorySearchForm(forms.Form):
    query = forms.CharField(required=False, max_length=100)

    def clean_query(self):
        value = self.cleaned_data.get('query', '').strip()
        value = strip_tags(value)
        return value
