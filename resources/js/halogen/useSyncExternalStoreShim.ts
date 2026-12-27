import { useSyncExternalStore } from 'react';

export { useSyncExternalStore };

export function useSyncExternalStoreWithSelector<Snapshot, Selection>(
    subscribe: (onStoreChange: () => void) => () => void,
    getSnapshot: () => Snapshot,
    getServerSnapshot: undefined | null | (() => Snapshot),
    selector: (snapshot: Snapshot) => Selection,
    _isEqual?: (a: Selection, b: Selection) => boolean,
): Selection {
    return useSyncExternalStore(
        subscribe,
        () => selector(getSnapshot()),
        getServerSnapshot ? () => selector(getServerSnapshot()) : undefined,
    );
}

export default {
    useSyncExternalStore,
    useSyncExternalStoreWithSelector,
};
