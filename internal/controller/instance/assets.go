package instance

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"mime/multipart"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"
	"k8s.io/utils/ptr"

	v1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

type imageAsset struct {
	name, env string
	*v1alpha1.UIImage
}

func images(a *v1alpha1.UIAssets) []imageAsset {
	return []imageAsset{
		{"logoLight", "LOGO_LIGHT_PATH", a.LogoLight},
		{"logoDark", "LOGO_DARK_PATH", a.LogoDark},
		{"emailLogo", "EMAIL_LOGO_PATH", a.EmailLogo},
		{"favicon", "FAVICON_PATH", a.Favicon},
		{"squareLogo", "SQUARE_LOGO_PATH", a.SquareLogo},
		{"backgroundImage", "BACKGROUND_IMAGE_PATH", a.BackgroundImage},
		{"defaultProfilePicture", "DEFAULT_PROFILE_PICTURE_PATH", a.DefaultProfilePicture},
	}
}

// Pocket ID stores the image but doesn't return its source URL.
func reconcileAssets(ctx context.Context, instance *v1alpha1.PocketIDInstance, c *pocketid.Client) error {
	ui := ptr.Deref(instance.Spec.UI, v1alpha1.UIConfig{})
	applied := instance.Status.AppliedAssetURLs
	if ui.Assets == nil && len(applied) == 0 {
		return nil
	}
	assets := cmp.Or(ui.Assets, &v1alpha1.UIAssets{})
	if applied == nil {
		applied = make(map[string]string)
	}
	var errs []error
	for _, image := range images(assets) {
		// Skip filePath assets because Pocket ID blocks API changes to them.
		// Keep the last applied URL for cleanup if the asset is later removed from the spec.
		switch {
		case image.UIImage == nil:
			if applied[image.name] == "" {
				continue
			}
			if err := image.remove(ctx, c); err != nil && !pocketid.IsNotFoundError(err) {
				errs = append(errs, fmt.Errorf("remove ui.assets.%s: %w", image.name, err))
				continue
			}
			delete(applied, image.name)
		case image.URL != "" && applied[image.name] != image.URL:
			if err := image.update(ctx, c); err != nil {
				errs = append(errs, fmt.Errorf("set ui.assets.%s: %w", image.name, err))
				continue
			}
			applied[image.name] = image.URL
		}
	}
	instance.Status.AppliedAssetURLs = applied
	return errors.Join(errs...)
}

func (image imageAsset) remove(ctx context.Context, c *pocketid.Client) error {
	switch image.name {
	case "logoLight", "logoDark":
		return pid.Check(c.DeleteLogoImage(ctx, &pid.DeleteLogoImageParams{Light: ptr.To(image.name == "logoLight")}))
	case "backgroundImage":
		return pid.Check(c.DeleteBackgroundImage(ctx))
	case "defaultProfilePicture":
		return pid.Check(c.DeleteDefaultProfilePictureImage(ctx))
	}
	// Pocket ID has no DELETE endpoint for the email logo, favicon, or square logo.
	return nil
}

func (image imageAsset) update(ctx context.Context, c *pocketid.Client) error {
	var body bytes.Buffer
	// Pocket ID's upload middleware requires multipart/form-data even when we send only a URL.
	w := multipart.NewWriter(&body)
	if err := w.WriteField("url", image.URL); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	contentType := w.FormDataContentType()
	switch image.name {
	case "logoLight", "logoDark":
		return pid.Check(c.UpdateLogoWithBody(ctx, &pid.UpdateLogoParams{Light: ptr.To(image.name == "logoLight")}, contentType, &body))
	case "emailLogo":
		return pid.Check(c.UpdateEmailLogoWithBody(ctx, contentType, &body))
	case "favicon":
		return pid.Check(c.UpdateFaviconWithBody(ctx, contentType, &body))
	case "squareLogo":
		return pid.Check(c.UpdateSquareLogoWithBody(ctx, contentType, &body))
	case "backgroundImage":
		return pid.Check(c.UpdateBackgroundImageWithBody(ctx, contentType, &body))
	case "defaultProfilePicture":
		return pid.Check(c.UpdateDefaultProfilePictureImageWithBody(ctx, contentType, &body))
	}
	return fmt.Errorf("unknown image %q", image.name)
}
