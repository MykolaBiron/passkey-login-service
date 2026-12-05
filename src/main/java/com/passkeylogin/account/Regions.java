package com.passkeylogin.account;

import java.util.Set;

/**
 * Coarse login regions: the area part of an IANA time zone ("Europe/Berlin" becomes "Europe").
 * The client sends it; we keep it only if it is on this fixed, public list.
 */
public final class Regions {

    public static final String UNKNOWN = "Unknown";

    public static final Set<String> ALL = Set.of(
            "Africa", "America", "Antarctica", "Asia", "Atlantic", "Australia", "Europe", "Indian", "Pacific",
            UNKNOWN);

    private Regions() {
    }

    public static String normalize(String clientValue) {
        if (clientValue == null) {
            return UNKNOWN;
        }
        String area = clientValue.strip();
        int slash = area.indexOf('/');
        if (slash >= 0) {
            area = area.substring(0, slash);
        }
        return ALL.contains(area) ? area : UNKNOWN;
    }
}
