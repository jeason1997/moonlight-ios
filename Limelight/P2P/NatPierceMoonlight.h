#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@class UIViewController, DiscoveryManager;
FOUNDATION_EXPORT void NatPierceSetDiscoveryManager(DiscoveryManager *manager);
FOUNDATION_EXPORT void NatPiercePresentSettings(UIViewController *presenter);

/// Starts (idempotently) the embedded NatPierce login, P2P tunnel and the
/// loopback forwarding endpoints used by this Moonlight fork.
FOUNDATION_EXPORT void NatPierceMoonlightStart(void);

/// True only after login, P2P rendezvous and all local relay listeners succeeded.
FOUNDATION_EXPORT BOOL NatPierceMoonlightIsReady(void);

/// A short credential-free state string for diagnostics.
FOUNDATION_EXPORT NSString *NatPierceMoonlightStatus(void);

NS_ASSUME_NONNULL_END
